# Principal stake / unstake / drain lifecycle

**Status:** LIVING CONTRACT — last verified 2026-09-19 at `dev@6c41bf820`
(the `PDM` propagation sweep, document 1 of 4 — the [`FOLLOWUPS.md`](../FOLLOWUPS.md)
"`PDM` propagation sweep" row); the funding claims in §2, §3, §3.1 and DQ2/DQ4
re-verified 2026-12-10 on `feat/single-stake-entry`, where `stake_in` is REJECTED
and `stake` funds its persona ([`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md) SV-Q1). This is the contract of record for the
**principal** (human-facing) economic staking surface: the §2 method surface
(frozen under A1 on 2026-07-01 and since landed leg by leg — §4a), the §3
firewall discipline it enforces, and the DQ1–DQ6 dispositions (§4), all six
closed (DQ3 and DQ4 at gate-6 §12.9, 2026-07-16). Every "built / not built"
claim below was re-verified against `dev` at the date above; the Round-0 /
Round-1 history that produced the contract lives in git and in the dated rows
of §4a, not in this banner.

Process discipline: [`126-sub-pr-design-discipline.mdc`](../../.cursor/rules/126-sub-pr-design-discipline.mdc)
(consensus-adjacent multi-round surface). A2 (audit-against-actual-code) is
load-bearing here — see §0.1.

**What this is / is not.** This is the **principal** (human-facing) lifecycle: stake
in, top up / partially release, release, drain rewards back to yourself. It is **not**
the archival persona `P` bond/scan machinery — that is
[`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) P2B-4 (the `P`-state FSM) and the
**built** `StakeEngine` actor. This doc sits one layer up, at the orchestrator.

**The archival unit is not defined here either — it is cited, never restated.**
Where this contract says *shard*, it means the unit `P` bonds, and that unit is
[`ARCHIVAL_PRUNED_DAEMON_MODE.md`](ARCHIVAL_PRUNED_DAEMON_MODE.md)'s: the archival
good is each transaction's prunable body plus its `pqc_auths` (`PDM-Q6` items 1–2); a
shard is a consecutive `tx_id` range `[b_k, b_{k+1})` closed on crossing `SHARD_BYTES`,
so its size lies in `[SHARD_BYTES, SHARD_BYTES + MAX_TX_SIZE)` and shards are neither
fixed-size nor leaf-derived (`PDM-Q-F32`); the segment freeze is retired and the
serving unit is the body (`PDM-Q12`), held in `P`'s serving store — the wallet's only
redb, owned by the `StakeEngine`, erased only on the two-epoch pin-release gate
([`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md) `WSS-Q1` (a), `WSS-Q8`;
`EPOCHS_BEFORE_PIN_RELEASE = 2`,
[`serve_set_source.rs`](../../rust/shekyl-engine-core/src/engine/stake_engine/serve_set_source.rs) L284).
No section below designs against leaves, `R_k`, or a frozen segment.

## 0. Binding framing (do not re-litigate)

- **Write against the `P` model, never the claim-era body.** The
  confidential-principal design (`StakeInstance`, `stake()` / `claim()` /
  `unstake()`, tiers, entitlement, nullifiers) is **deleted, not stubbed**: the
  claim-era specs were deleted under rule 95's standing instruction, and the
  `shekyl-staking` crate was deleted with PR #232 (2026-07-02; no `StakeInstance`, `LockTier`, `StakeTier` or
  `TierTable` symbol exists under `rust/` — DQ6). A method carrying `claim` / `tier` /
  `StakeInstance` is wrong by construction. (`unstake` was later re-minted as the
  user verb for the gate-4 `Release` post — PR-C, §4a — which shares nothing with
  the claim-era method but its spelling.)
- **The principal has no consensus FSM of its own.** Its lifecycle is **ordinary
  `CTTypeFcmpPlusPlusPqc` transfers** to/from `P` plus firewall discipline. The only
  consensus-special legs belong to `P`: the gate-4 `txin_archival_bond_post` (bond
  post/debit) and the reward-emission mint. The consensus FSM belongs to `P`
  (`AdmissionPending / Bonded / Slashed / Exited`; FSM-retool P2B-4).
- **Secret-locality (rule 36 / gate-6 §9.6).** `P.view_sk`, `P`'s spend material, and
  `bond_spend_sk` never leave the `StakeEngine` actor — a property **confirmed in
  code** (§0.1), not aspirational — and the same actor owns `P`'s serving store
  (`WSS-Q1` (a), above). Principal-side transfer building routes through
  `KeyEngine` / `PendingTxEngine`; only constructed vins (unsigned — SA-2b),
  assembled persona-bound signed txs, public views, and scalar
  projections cross the boundary.
- **No consensus or wallet minimum on admission** (gate-7 closed bonds-only; gate-6
  §2.5 no-minimum-at-any-layer pin). Stake-in is value movement, not a consensus action.

### 0.1 Substrate re-check (A2 — re-verified 2026-09-19 at `dev@6c41bf820`)

Three Round-0 claims were **overstated on the "unbuilt" side** and were corrected at
Round-1 open (2026-07-01) so the design ran against what existed; the table stands at
the current pin, with the gaps it named since closed where the third column says:

| Round-0 claim | Substrate finding (`dev`) | Correction |
|---------------|---------------------------|------------|
| "None of [the method surface] exists today (only three `StakeInstance` future-work comments)" | `StakeEngine` actor is substantially built: `StakeEngineHandle::spawn` + `impl Message` for `MintPersonaHandle` / `ActivatePersona` / `ActivePersona` / `PlanBondPost`→`BondPostPlacement` (né `SignBond`) / `AssembleBond` / `ScanStep` / `RetireBondedPersona` ([`stake_engine/`](../../rust/shekyl-engine-core/src/engine/stake_engine/) — actor + message handlers) | The **`P` persona/bond substrate is landed**; what was missing was only the **principal orchestrator surface** (`stake_in` … `drain` / queries) — since built, §4a |
| `P` HKDF derivation is a gate-6 Round-1 lone carry ("not yet built") | `ArchivalPKeys` + derivation **built** in [`archival_p.rs`](../../rust/shekyl-crypto-pq/src/archival_p.rs) (23 KB); `bond_spend_sk` present; `BondPostKind::JoinMarket { bond_spend_pk }` serializer in [`shekyl-wire`](../../rust/shekyl-wire/src/transaction.rs) | `P` derivation + the bond-post **wire serializer** are not a blocker; the gap was the non-JoinMarket **connect-path** verify (since landed — §5 item 2) + the principal driving methods (since built — §4a) |
| Secret-locality of `P` keys is a forward requirement on the retool | `StakeEngine` already **owns** `spend_sk`/`view_sk`/`ml_kem_dk`/`hybrid_sign_sk`/`bond_spend_sk` (ArchivalPKeys, never `Clone`, `ZeroizeOnDrop`); emits `JoinMarketVin` / `ScanStepResult`, never keys | DQ2 is **confirmed by the built actor**, not a design still to make |

The orchestrator is `Engine<S,D,L,E,R,P,F>` ([`engine/mod.rs`](../../rust/shekyl-engine-core/src/engine/mod.rs) L599), holding `key: KeyEngineHandle` (L644), `pending: P` (L722), `stake: Option<StakeEngineHandle>` (L902). Principal transfers build through `Engine::build_pending_tx` ([`pending.rs`](../../rust/shekyl-engine-core/src/engine/pending.rs) L992) → the `PendingTxEngine` implementor ([`traits/pending_tx.rs`](../../rust/shekyl-engine-core/src/engine/traits/pending_tx.rs) L133) → `KeyEngine` sign. **The principal surface is a composition layer over primitives that already exist**, not a new engine — and since 2026-09-03 every leg of it is landed and user-reachable (§4a, §5) *(as written: "every leg but the `HoldingsUpdate` producer" — that kind is REJECTED 2026-09-20, §5.3, so there is no leg left to land; the `Reinstate` producer, §5 item 2, is the one open item and is not a lifecycle leg)*.

### 0.2 Structural principle — projection-and-gate over `P`'s observed FSM (the design spine)

The principal has no consensus FSM (§0); the **positive, load-bearing** statement is
stronger: **the principal lifecycle is a projection-and-gate over `P`'s scan-observed
consensus FSM, not an independent state machine.** The orchestrator is a **read-model**
over `P`'s public FSM (`AdmissionPending / Bonded / Slashed / Exited`, derived by the
`StakeEngine` scan) **plus a validity gate** on human actions — it *observes* `P`'s
consensus state and *refuses* actions `P`'s state does not permit; it never drives that
state. Every principal action is gated on the observed state: `release()` is valid only
when `P` is `Exited` post-cooldown; `drain()` reads `P`'s non-escrowed outputs;
`release_readiness(P)` is a countdown off `P`'s observed exit + the cooldown constant.

**Make-bad-states-unrepresentable target (rule 05 / rule 118).** A principal action must be
**constructible only from a `P`-FSM-state token that permits it**, so "release a still-`Bonded`
`P`" is *unrepresentable*, not runtime-checked. This is **already the built actor's
discipline**, not a new invention: `RetireBondedPersona` is constructible only with a
`RetirementWitness` ([`stake_engine/`](../../rust/shekyl-engine-core/src/engine/stake_engine/) —
types + actor handlers), and `PlanBondPost` (né `SignBond`) consumes a **single-use**
`PersistedBondTicket`.
Round 1 extends the same pattern to the principal surface — e.g. `release()` takes an
`ExitedConfirmed` witness minted from the scan-observed FSM, the sibling of
`RetirementWitness`. This principle sharpens **DQ2** (orchestrator = read-model + gate;
actor = secrets + bond path) and **DQ5** (the queries *are* that read-model).

## 1. The four principal↔`P` legs (all transfers except the bond post)

Per [`design/PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) §2.4 tx-legs table:

| Leg | Tx shape | Notes |
|-----|----------|-------|
| **Stake-in** | ordinary FCMP++ transfer, principal → `P` stealth outputs (main tree) | privacy = base FCMP++; **no minimum** (DQ1); GF-7 funding shape/timing discipline applies |
| **JoinMarket / Reinstate / Release** | `txin_archival_bond_post` (gate 4, the only consensus-special `P`-identity leg) | Three live kinds. `Reinstate` is zero-money and in place (`post == current`). Holdings change by persona rotation — a new `JoinMarket` and `Release` of the old bond — not by a fourth post kind. `HoldingsUpdate` (byte 3) is **REJECTED 2026-09-20**; `from_u8(3)` is `InvalidPostKind`. *Records-was:* "join-Market / re-bond / holdings-update / release". Kind table: [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) §3.2 |
| **Reward emission** | special mint leg (membership-only backing + work payload) | **not a principal action** — consensus mints to `P`; see [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) |
| **Reward sweep / terminal drain** | ordinary FCMP++ transfer(s) `P` → principal | delay-floored by consensus (`RELEASE_COOLDOWN_EPOCHS`); the output-count discipline was retired 2026-07-16 as phantom (F-W10, gate-6 §12.9 — §3 GF-4, DQ3); bond returns via gate-4 `Release`, **not** the drain |

## 2. Method surface (signatures frozen per A1 on 2026-07-01; bodies landed per §4a)

Layered on the orchestrator `Engine<…>` over the built `StakeEngineHandle`
(`spawn` / `mint_handle` / `begin_serving` / `end_serving` / `active_persona` / `plan_bond_post`
→ `JoinMarketVin` / `scan_step` / `retire_bonded_persona`). `activate_persona` is
deleted (SINGLE_STAKE_ENTRY SV-Q4, 2026-12-10): the serving slot is set at spawn
from the chain, by `begin_serving` at a stake's due, and cleared by `end_serving`,
which also ends the slot for the session: `begin_serving` refuses it after.
**A1 function-body
replacement contract:** the signatures below froze on 2026-07-01; each body was filled
in place by the PR that owns it (§4a PR map) — no signature churn between "surface"
and "implement." Status per method is the §4a row's.

- ~~**`stake_in(amount) -> PendingTx`**~~ — **REJECTED 2026-12-09**
  ([`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md) SV-Q1; reopening never). The
  funding is the next bullet's: `first_stake` funds the persona it stakes with one
  output (`stake_funding_request`, `bond_orchestrator.rs`), so no persona is funded
  without a plan. The rules below for that funding still hold; only the separate
  verb is gone. *(As written, landed 2026-07-18 in `principal_stake.rs`, since
  deleted: "ordinary FCMP++ transfer principal → the active
  `P`'s stealth receive address (from `ActivePersona`/`PersonaIdentity`). No band /
  range-proof / tier / minimum (DQ1). Composes `build_pending_tx` + `KeyEngine`;
  **touches no `P` secret** (`P` appears only as a public recipient address). GF-7
  funding-shape hygiene (DQ4) is a wallet-local default, not a consensus gate. **Cold-start
  bond funding is structured `bond_floor + cover`** (not arbitrary) and originates the SP-7
  cover the built `CoverDiscovery` must later detect — cross-surface contract in §3.1.
  **Single-output funding (GF-4b support):** each admission funds `P` as **one** structured
  `bond_floor + cover` output, so the GF-4b bond-post sweep consumes a single input — keeping the
  P-public bond post's input-count from signalling funding-tranche count. Multi-tranche funding of
  one admission is a **conscious exception**, not the default.")*
- **`fund_bond` / `join_market(shards) -> PendingTx`** (LANDED as `StakeFacade::first_stake`,
  wallet-RPC `stake` — §4a PR-P3) — funds the cursor persona with one output carrying
  the amount plus the system-drawn cover, persists the plan, saves the funding bytes
  and submits (`SINGLE_STAKE_ENTRY.md` SV-Q1, 2026-12-09); the bond post then drives the **existing**
  `StakeEngine::AssembleBond` (built; the vin-only `PlanBondPost`, né `SignBond`,
  remains for the composition KAT) + submit. Surface-A signing with `P`-identity +
  funding inputs happens **inside** `StakeEngine` at assemble (the vin itself is
  unsigned — SA-2b); only the persona-bound signed tx bytes cross the boundary.
  `shards` are `PDM-Q-F32` shard ids; which are bondable (closed shards, never the
  open frontier) is `PDM-Q6` item 3's rule, read from the daemon — not this surface's.
- ~~**`partial_release(shard) -> PendingTx`**~~ — **REJECTED 2026-09-20** with its
  kind: `HoldingsUpdate` is unrepresentable (`from_u8(3)` is `InvalidPostKind`, PR
  #808), so there is no per-shard drop to produce. An operator who wants fewer shards
  rotates — posts a new bond and releases the old one — and pays the cooldown (§5.3.3).
  *(As written: "OWED — the `HoldingsUpdate` producer, §5 item 2 — voluntary
  `HoldingsUpdate` drop (gate-4 `post_kind = 3`, `bond_debit = FLOOR`) … Dropping a
  shard from the bond does **not** erase it from `P`'s serving store: erasure waits
  for the two-epoch pin-release gate (§0; `WSS-Q8`), never the drop." The erasure gate
  survives on its remaining causes — slash and `Release`; §5.3.2 row 5.)*
- **`release() -> PendingTx`** (LANDED as `AssembleRelease` + `Engine::submit_release`,
  user verb `unstake` — §4a PR-P4) — terminal collateral return (gate-4
  `post_kind = 2`), only from `Exited` post-cooldown; refund at `bond_floor`. A
  `StakeEngine` bond-debit op (the surface-A `pqc_auths` slot under `bond_spend_pk`).
- **`drain(to_principal) -> Vec<PendingTx>`** — the `P` → principal exit. *(The
  "multiple outputs / txs under GF-4 output-count discipline" shape constraint was
  retired 2026-07-16 — F-W10, gate-6 §12.9; the drain is an ordinary FCMP++ transfer,
  its tx/output shape unconstrained by firewall design. The `Vec` return stands for
  ordinary coin-selection reasons, not discipline.)* Consumes `P`'s **non-escrowed**
  outputs only. LANDED as `submit_drain` / `drain_to_principal` (§4a PR-P5): a
  `StakeEngine` `P`-spend op (uses `view_sk`/per-output spend from the `ScanStep`
  identification) feeding `PendingTxEngine`; the terminal sweep is `collect_unstaked`.
- **Query surface** — owner-grade, secret-free projections returning **View** structs:
  `principal_stakes()`, `bonded_holdings(P)`, `drainable_balance(P)`,
  `release_readiness(P)` (cooldown countdown). Report emission **receipts**, not claim
  entitlements. Secret-locality per DQ5. Shipped: `staking_read_view` (wallet-RPC
  `get_staked_balance` / `get_staked_outputs`) and `drain_balance_aggregate`
  (`get_drain_balance`); `release_readiness` is deferred on persona addressing
  ([`FOLLOWUPS.md`](../FOLLOWUPS.md)); `principal_stakes()` is owner-local and
  RPC-forbidden by DQ5 (§4a PR-P6).

## 3. Firewall discipline this surface must enforce (load-bearing)

- **GF-4 — drain delay floor.** The delay floor is consensus-pinned
  (`≥ RELEASE_COOLDOWN_EPOCHS × SETTLEMENT_EPOCH_BLOCKS` ≈ 28 days,
  [`ARCHIVAL_TIMING_CONSTANTS.md`](ARCHIVAL_TIMING_CONSTANTS.md) §7) and stands. The
  output-count half GF-4 once carried ("decorrelated-drain output-count discipline" —
  *a single lump sweep re-links reward history to one principal cluster even with the
  delay satisfied*, gate-6 §2.4) is **retired as phantom** — F-W10, gate-6 §12.9
  decision 2, ratified 2026-07-16: under FCMP++ the drain is not an identifiable
  transaction (no spend graph; spend set unenumerable; reward-output spends carry no
  `P`-typing), so its output count is not an observable, and the lump-sweep attack was
  a CryptoNote/ring-signature-lineage carry with no substrate on this chain. No count
  rule is owed and GF-4 does not block `drain()` / `release()` (DQ3). The drain's
  privacy spec is F-D1 / F-D2 (gate-6 §12.3 / §12.4), landed pre-code.
- **GF-4b — emission backing-lineage sweep (mandatory; the `pqc_pk`-reveal fix).** The emission
  vin reveals the backing output's `pqc_pk`, deterministically identifying that one output
  ([`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) §7.3; gate-6 §2.4 GF-4b ladder). Safe **iff**
  the backing is never a **raw pre-bond-post funding output** — the only lineage rung whose reveal
  newly identifies the funding tx and its timing. Made **structurally empty**, not dispreferred:
  **the bond post and every re-bond consume ALL of `P`'s spendable funding outputs as inputs —
  sweep, not coin-select.** Everything `P` holds afterward is bond-post change, so no raw funding
  output survives backing-eligible and first-emission backing is necessarily bond-post change
  (rung 2). **Sweep ≠ bond-everything:** the bond-post tx *outputs* return `cover` / operating
  capital as ordinary change (§3.1), so liquidity survives — laundered through a `P`-public tx whose
  FCMP++-hidden spend is itself the churn hop; **no separate churn tx exists to fingerprint.**
  **Wargamed residual:** the input *count* on the P-public bond post weakly signals funding-tranche
  count — closed because the stake funds each admission as a **single structured
  amount-plus-cover output** (§3.1), so the sweep consumes one input; since 2026-12-09 no
  other funding entry exists (`SINGLE_STAKE_ENTRY.md` SV-Q1, `stake_in` REJECTED), so
  one output is the only shape. Funding↔bond-post *timing* stays the standoff machinery's job (GF-7), unchanged.
  **Designed in at birth, verified at source (2026-07-01; re-verified 2026-09-19 and
  2026-12-10):** the sweep is a design constraint the funding path was built to, not a
  policy bolted onto existing code. The funding is `stake_funding_request`
  ([`bond_orchestrator.rs`](../../rust/shekyl-engine-core/src/engine/bond_orchestrator.rs)),
  one recipient to the persona being staked;
  `the_funding_is_one_output_to_the_persona_being_staked` (`bond_orchestrator_tests.rs`)
  asserts the shape, citing GF4b-2. *(As of 2026-09-19 the funding was `stake_in`,
  `principal_stake.rs`, since deleted.)* The sweep half is `sweep_funding_outputs`
  ([`bond_funding_selection.rs`](../../rust/shekyl-engine-core/src/engine/bond_funding_selection.rs) L211):
  it takes `P`'s **whole** funding-record set as an iterator and filters only by slot,
  reservation and spendability (`SpentRecordsDurablyPruned`-witness-gated) — there is
  no subset parameter, so the non-sweep state is a function that was never written;
  the consume-everything callers (bond post, claim fee sweep) refuse a pool past their
  funding limit rather than leave a subset alive. Only the terminal exit, which owes no
  consume-everything invariant, takes a subset, through its own selection
  (`select_exit_funding`): the longest largest-first prefix that funds itself at its own
  price. The change is constructor-minted
  (`JoinMarketVin` pattern,
  [`archival-bond-builder/lib.rs`](../../rust/shekyl-archival-bond-builder/src/lib.rs) L69–77).
  It lands beside the funding↔bond-post decorrelation reasoning at
  [`stake_engine/helpers.rs`](../../rust/shekyl-engine-core/src/engine/stake_engine/helpers.rs) L382
  ("defeating the gate-6 firewall") and the SP-3/SP-5 dual-extract that reconciles
  funding + bond-post as two scanned events — not against it. **Lineage classification
  (GF-4b PR, 2026-07-08):** `MintLineageOutput` is a classification at the dual-extract
  seam ([`pscan_state.rs`](../../rust/shekyl-engine-state/src/pscan_state.rs) L109),
  persisted on `PFundingOutputRecord` with `spendable_height` via the shared
  `eligible_height` — a **new** classification, not an upgrade of an existing field,
  since `is_miner` lives on `OwnedTxLeaves` and never reaches the pscan pipeline
  ([`ARCHIVAL_GF4B_BACKING_LINEAGE.md`](ARCHIVAL_GF4B_BACKING_LINEAGE.md) §2.1 items
  2–3); `BackingSet` ([`engine/backing_set.rs`](../../rust/shekyl-engine-core/src/engine/backing_set.rs) L71)
  is constructor-gated over `{EmissionReward, BondPostChange}` with the GF4b-3 survivor
  tripwire armed, plus the zero-pre-bond-output test. The eligible-lineage set has **no
  miner rung**: `P` is shard-serving only, mining stays under the principal, and
  coinbase-to-`P` is an anomaly classifying rung 3 (GF4b-1 owner ruling). The C-1
  residue (arity-1 selector, `EmissionReward` scan arm, integration test) is enumerated
  with named criteria at `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §5.
  Make-bad-states-unrepresentable on the funding shape — designed in at birth.
- **GF-7 — principal→`P` bond-funding structural distinguishability.** Lump funding
  from a fresh principal output immediately before first emission/join is a correlation
  channel (gate-6 §2.5). The GF-7 instrument was built and its verdict **withdrawn in
  full 2026-07-23** (gate-6 §6 R4 cell; WI-4 §13.1): the entry-seam channel it graded
  was never on the chain, the instrument stays fail-closed as a dispersal tripwire, and
  the surviving entry-seam channel is GF4b-2's funding-input count — the single-output
  shape above. Ramp-vs-lump is a wallet-local default, not an open design question
  (DQ4). **No funding minimum at any layer** is pinned (gate-6 §2.5).
- **GF-10 — within-epoch timing** now applies to bond ops, not just emission (gate-6
  §6 Round-4 re-scope).

### 3.1 Cover-form cross-surface contract — the stake's funding ↔ SP-7 `CoverDiscovery`

**Wire-frozen dissociation (GENESIS §2.0, Q11).** The bond floor is **public but
covered-and-dissociated**: the principal sends `bond_floor + cover (+ operating capital)` to
`P`; `P` stakes the floor and holds the **`cover`** as a **confidential change-to-`P`
output**. So the stake's cold-start bond funding is **not an arbitrary-amount transfer** —
its amount is structured, and the `cover` output it originates **is** the SP-7 **cold-start
cover** whose absence induces the **TM-3 re-link** and which the **built** `CoverDiscovery`
([`cover_discovery.rs`](../../rust/shekyl-engine-core/src/engine/pscan/cover_discovery.rs))
detects on the `P` side. The stake's funding (`stake_in` until 2026-12-09, `SINGLE_STAKE_ENTRY.md` SV-Q1) is the **origination** of that cover; `CoverDiscovery`
is its **detection** — one design split across two surfaces, which must agree by construction.

**Verified at source — the contract is a recovery-path + window + entropy-draw agreement,
NOT a shared wire type.** The intuitive "one shared cover type" target does **not** hold, and
*why* is load-bearing: the wire deliberately gives the cover **no special field** — it is "an
ordinary confidential `tagged_key` output" (GENESIS §2.0) — for the **identical
anti-fingerprint reason DQ1 rejects `C_stake`** (a special cover field would itself
distinguish the funding tx). Consequently:

- `CoverDiscovery::classify(cover_window, cover_found: Option<BlockHeight>, covered)`
  consumes an **`Option<BlockHeight>`**, not a cover struct; the cover output is recovered
  **generically** by `P`'s dual-scan (`scan_output_recover_with_ml_kem_dk`) like *any* `P`
  output — SP-7 does not build or type the cover (module docs, `cover_discovery.rs`).
- So the cross-surface invariant is that the cover the stake's funding emits must be **(a)** recoverable
  by the same `P` dual-scan `CoverDiscovery` reads (automatic — it is an ordinary output to
  `P`'s address), **(b)** landed in the `cover_window` `CoverDiscovery` classifies over, and
  **(c)** dissociating by the **entropy of the cover-amount draw** (`shekyl-standoff`; GENESIS
  §2.0 "the cover defense reduces entirely to the entropy of the cover draw" — a
  genesis-adjacent security crux to pin before bond-tx assembly). *Which* output is the cover
  is the principal's **owner-local bookkeeping** (DQ5 `principal_stakes()`), not an on-wire
  marker.

**Make-bad-states-unrepresentable (rule 05) — corrected target.** Because the cover has no
special form, there is no cover struct to get wrong; the seam's robustness comes from "any
output the stake sends to `P` is recovered by the same scan," so a funding cover the scan
cannot see is nearly unrepresentable. The residual is **window/timing + the entropy draw** —
and the built `CoverDiscovery` already forecloses the *silent* re-link: a wrong `Found` trips
a `debug_assert` (recovered cover outside the window), and `AbsentVerified` authorizes only a
re-fund **consideration** — never an auto-re-fund — and only with a `TipCurrencyToken` +
operator decision (`refund_consideration`; TM-3). So the Round-1 obligation here is to **pin
the cover-draw entropy and funding-window semantics as the shared parameters** (jointly with
2c-2b bond-request assembly, [`ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md`](ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md)
§SP-2.d), **not** to invent a shared cover type.

**One shared derivation, not two-plus-a-KAT (the Round-1 entry question).** The relocated
unrepresentability is subtler than a witness type: with no cover type, the target is not
"forbid a bad cover value" but **"forbid the send path and the scan path from drifting"** —
the output the stake's funding builds and the output `P`'s dual-scan recovers must derive from **one
shared construction**, not two that happen to agree. If they are **one** tagged-key
constructor both sides call, the sameness is *structural* (unrepresentable); if they are two
functions with a KAT asserting agreement, that is the *weaker* form — drift compiles clean
between KAT runs (the Track-B generator-KAT failure mode). §3.1's contract must pin **which**,
and the **cover-amount entropy draw specifically wants the single-shared-derivation
treatment**, not assert-two-agree: an entropy draw the send and scan/window paths compute even
slightly differently is a silent correlation or a missed cover that no type check catches.
**This is the Round-1 entry question for this surface** (§5.1).

## 4. Round-1 dispositions (DQ1–DQ6)

### DQ1 — no principal-side committed-stake wire survives. **CLOSED (plain transfer).**

**Decision.** Stake-in is a **plain ordinary `CTTypeFcmpPlusPlusPqc` transfer**,
principal → `P` stealth outputs on the main tree. **No `C_stake`, no range proof, no
band, no minimum.** The §2.1 "principal role open" reopen-pointer is **retired**. This is
**not merely a reasoned Round-1 disposition — it is the frozen genesis wire**:
[`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md) §2.0/§2.1 (**Q11, locked
2026-06-20**) sheds cleartext `txout_to_staked_key` + `txin_stake_claim` and makes staking
transfer-shaped admission under `P` — transfer legs + the gate-4 bond post, **nothing
else**. The bond floor is public but **covered-and-dissociated**, not a hidden stake (§3.1).

**Rationale — the committed-stake alternative is *strictly dominated*, not merely
disfavoured (four independent legs, any one sufficient):**

1. **The consumer is deleted.** `C_stake` / range-proof / band existed only to serve
   the confidential-yield / entitlement superstructure (exact-yield = secret-weight ×
   public rate). The rebase replaces reward with a work-scored mint to `P` (emission
   leg §4); no reward path reads a principal stake amount. `band` + `band_sum` are on
   the *Delete* table (PHASE_2B §2.1).
2. **No consensus predicate reads the amount.** Gate-7 closed **bonds-only** with no
   `ADMISSION_MIN_ATOMIC` and no admission proof (emission §7.4/§10.2; sim ledger G7).
   A range proof proves `amount ≥ min` — with no minimum, it proves nothing. Sybil
   pricing is `bond_floor × shards` at join-Market, not `P`-balance.
3. **A committed-stake wire *breaks* the firewall it would purport to serve.** Stake-in
   must be **byte-indistinguishable from an ordinary transfer** (§2.4 "indistinguishable
   from normal transfers on-chain"; gate-6 §9.6 invariant 1). A `C_stake` artifact is a
   *distinguisher* that fingerprints stake-in, converting a private funding transfer
   into a labelled one. The amount is already hidden by the transfer's own output
   commitment (base FCMP++ CT amount privacy) — `C_stake` is redundant *and*
   harmful.
4. **It is spec-only debt.** `C_stake` has **no C++ symbol** (REWARD_EMISSION_VIN_PLAN
   §5; gate-6 §1 "Entitlement / `C_stake` / 3C subtree — Deleted"). Retiring it deletes
   *planned* work, not shipped code (rule 16 — inherited-from-own-prior-design flow that
   contradicts the rebased threat model is *migrated, not rationalized*).

**Reversion clause (rule 21) — at genesis-tag level.** Reopen **iff a future V3.x consensus
rule reads the principal stake amount** (e.g., an emission rule keyed on principal balance,
or a demonstrated need to prove a per-principal stake bound). Not reopened by "uncertainty
about future flexibility" — that is the rule-21 optionality-debt anti-pattern that gate-7 /
gate-6 §2.5 already rejected on the sibling admission-minimum question. **Bar note:** because
plain-transfer *is* the frozen Q11 genesis tag decision (above), reopening it is a
**genesis-seal / genesis-tag change**, not a Round-1 design edit — a materially higher bar
than "reopen if a minimum emerges."

**Forward-action (A5 — doc sweep).** [`GENESIS_TX_WIRE_FORMAT.md`](GENESIS_TX_WIRE_FORMAT.md)
Q11 (`0x04 txout_to_staked_key`) still described the principal as "a `C_stake` Pedersen
commitment kept off-wire in the wallet's `StakeInstance`" — **stale claim-era text this
decision falsifies**. Corrected in the Round-1 doc sweep to "no principal commitment on-
or off-wire; stake-in is a plain FCMP++ transfer" (retraction hygiene — a decision is
not closed until every artifact reflects it).

### DQ2 — attachment point. **CLOSED (orchestrator method surface; `P`-secret legs delegate to `StakeEngine`).** Confirmed by substrate.

**Decision.** The method surface **attaches at the orchestrator** (`Engine<…>`), which
holds the engine handles and *sequences* them. The orchestrator holds **no secrets**.
Secret-touching work splits by *whose* secret it is, and executes inside the owning
actor:

| Method | Secret touched | Executes in | Crosses boundary as |
|--------|----------------|-------------|---------------------|
| the stake's funding (`first_stake`; `stake_in` REJECTED 2026-12-09) | principal spend/view | `KeyEngine` + `PendingTxEngine` (built path) | signed principal tx; `P` = public recipient keys |
| `fund_bond`/`join_market` | `P`-identity + funding inputs | `StakeEngine::AssembleBond` (built; `PlanBondPost` constructs the vin only — SA-2b) | persona-bound signed tx bytes (`PBoundBytes`) |
| ~~`partial_release`~~/`release` | `bond_spend_sk` (debit authorizer) | `StakeEngine` bond-debit op (`AssembleRelease` built; `partial_release` REJECTED 2026-09-20 with `HoldingsUpdate`, §5.3) | persona-bound exit bytes; the `pqc_auths` slot under `bond_spend_pk` |
| `drain` | `P.view_sk` + `P` per-output spend | `StakeEngine` `P`-spend op (`submit_drain`, built), from `ScanStep` id | signed `P` spend vin(s) |
| queries | `P.view_sk` (only `drainable_balance`) | `StakeEngine` | scalar / View struct (§DQ5) |

**Refinement of the Round-0 sketch.** Round-0 said principal methods attach at the
orchestrator "**not** on the `StakeEngine` actor." That is right for the stake's funding but
incomplete for the bond-debit and drain legs: those are **`P`-secret operations that
must execute *inside* `StakeEngine`** (rule 36 — `P.view_sk`/`bond_spend_sk` never
leave the actor). The correct statement: the *methods* attach at the orchestrator; the
*`P`-secret sub-steps* delegate to `StakeEngine`, which returns assembled signed
txs / constructed vins / views —
never raw `P` keys pulled up to the orchestrator. This is **already the built shape**
(`AssembleBond`→`PBoundBytes`, `PlanBondPost`→`BondPostPlacement`,
`ScanStep`→`ScanStepResult`; §0.1) — Round 1 extended it with the debit/spend
message ops that PR-P4 / PR-P5 then built.

**Rationale.** Rule 36 (secrets in Rust, held by their owning actor) + rule 00
priority-1 (security): compromise of the orchestrator reveals no `P` key; compromise of
`P`-identity reveals nothing spendable (bond debits go through the domain-separated
`bond_spend_sk`, gate-4 §4.1 / gate-6 §9.6). No new secret ever lands in the orchestrator.

### DQ3 — drain output-count discipline (GF-4). **CLOSED 2026-07-16 without a count rule (F-W10, gate-6 §12.9 decision 2).**

**Decision.** The count rule DQ3 waited on is retired as phantom (§3 GF-4): the drain
is not an identifiable transaction under FCMP++, so no observer can count its outputs,
and the numeric/shape pin this question deferred to gate-6 R4 had nothing to pin
against. What the drain owes instead is its privacy **spec**, landed pre-code: the
amount computation strips `{lineage, epoch, height}` and runs as an aggregate-scalar
stage (F-D1, gate-6 §12.3; `drain_amount.rs`), with the non-round-sum UI default
(F-D2, §12.4). The delay floor stays consensus-pinned (§1). The implementation gates
that outlived the count rule — the emission output shape and the F3 wire freeze —
were discharged when the emission leg landed (§4a PR-P5, 2026-08-26), and `drain`
shipped against them.

**What survives from the deferral.** The persona-rotation co-trigger (§5.1 item 2): a
profit-taking drain *is* a rotation, so the drain's timing and the new `P`'s
first-on-network appearance are one event at the network layer and must be jointly
uncorrelated. That seam is the rotation round's (gate-6 2d-2), not an output-count
seam, and it did not dissolve with GF-4's count rule.

### DQ4 — bond-funding shape (GF-7). **CLOSED at gate-6 §12.9 (2026-07-16); GF-7's verdict withdrawn in full 2026-07-23.**

**Decision.** The **no-minimum-at-any-layer** half is pinned (gate-6 §2.5). The
ramp-vs-lump half is **not an open design question** (gate-6 §6 R4 cell): the GF-7
instrument's verdict was withdrawn because the entry-seam channel it graded was never
on the chain, and the funding default was accepted as F-D2-class (gate-6 §12.9). What
remains is the two-regime wallet-local default this surface names — non-consensus,
with the funding↔bond-post *timing* owned by the standoff machinery (§3 GF-4b):

- **First join (bootstrap).** `P` has no earnings yet, so the first bond comes from
  principal funding — the stake's single structured amount-plus-cover output
  (§3.1) — with **≥ 1 settlement-epoch separation** between the principal→`P` funding
  transfer and join-Market (timing-constants §7) + sourcing jitter, not a fresh
  principal output spent immediately into the bond.
- **Recurring reinstate-topup.** Prefer **fund-from-earnings ramp** (≥ 2 settlement epochs
  of `P`-local earnings, timing-constants §7 / T-A6) over a fresh principal→`P` lump, so
  top-ups do not re-open the principal→`P` correlation channel each reinstate — the regime
  split 2c-2b SP-2.d confirmed (§5.2).

The stake's funding (DQ1; `stake_in` until 2026-12-09) is the wallet primitive both regimes drive; the timing/shape policy
sits above it.

### DQ5 — query-surface secret-locality. **CLOSED.**

**Decision.** All four queries return **owner-grade View structs**, never openings or
keys (inheriting the claim-era R0-D3 discipline: list/query messages return `*View`
only). Disposition per projection:

| Query | Data source | Secret? | Boundary crossing |
|-------|-------------|---------|-------------------|
| `bonded_holdings(P)` | public `ArchivalBondRecord` (P_canonical_id-keyed consensus state) | **No** — public | bond-record cache read; no actor round-trip needed |
| `release_readiness(P)` | `last_served_epoch` (public bond field) + `RELEASE_COOLDOWN_EPOCHS` | **No** — public + arithmetic | derived countdown |
| `drainable_balance(P)` | `P`'s non-escrowed output set (needs `P.view_sk` scan) | **Yes** | computed **inside `StakeEngine`**; returns an **aggregate `Amount` scalar** — `view_sk` and per-output secrets never leave |
| `principal_stakes()` | wallet-local bookkeeping (which `P`s the principal funded) | **Owner-grade** | **the P↔principal linkage itself** — owner-local only; **must never cross RPC / diagnostic / log surfaces** (gate-6 §5 / §9.6 invariant) |

**Rationale.** All four queries *are* the §0.2 read-model — projections, never drivers.
Three project **public bond state + the principal's own ledger** (`bonded_holdings`,
`release_readiness`, `principal_stakes`); `drainable_balance` projects the `StakeEngine`'s
**`P`-scanned ledger** — `P.view_sk` is used at *scan* time (`ScanStep`), never at query
time, and only the aggregate scalar crosses. **No query crosses a `P` secret.**
**Wire-confirmed (two-paths-one-answer):** the split maps onto the frozen wire —
`bonded_holdings` projects on-chain public state (`bonded_total_atomic == bond_floor` on the
bond-post arm, GENESIS §2.5), while rewards are stealth emission outputs to `P`, so
`drainable_balance` needs the scan. The wire produces the same split reasoning did.
`principal_stakes()` *is* the firewalled edge (P↔principal↔human) — it is
the one projection whose leakage defeats the whole model, so it is owner-local and
RPC-forbidden, matching the recalled principle that the firewall protects **only** the
P↔principal edge (`P`'s own shards/rewards are public by design). The single
secret-dependent computation (`drainable_balance`) executes in the actor that owns
`P.view_sk` and emits a scalar — the same "secret work in, projection out" shape the
built `ScanStep` already uses. **Report receipts, not entitlements** — there is no
claim-era entitlement projection to expose.

### DQ6 — `shekyl-staking` deletion sequencing (rule 15). **CLOSED — the crate is deleted (PR #232, 2026-07-02).**

**Decision, as executed.** The claim-era staking stack went by dependents, in two
tiers. Tier A (`StakeRegistry` / `StakeEntry`, `distribute_staker_rewards`,
`entitlement.rs`) had zero production dependents — dead confidential-era
superstructure (reserve-DLEQ, pool-division rewards), deleted first. Tier B
(`StakingMeta`, `LockTier` / `StakeTier` / `TierTable`) was the cleartext-tier model
wired into the scanner's per-output staking metadata and the economics tier-table
snapshot — claim-era architectural inheritance to migrate (rule 16), since the `P`
model replaces staker-wide **tiers** with per-shard **bonds** (gate 4) and the genesis
wire has no staked-output type (GENESIS_TX_WIRE_FORMAT Q11) — so its consumers were
cut first and the symbols followed. Both tiers, and the crate, are gone: no
`StakingMeta`, `LockTier`, `StakeTier`, `TierTable` or `StakeInstance` symbol exists
under `rust/` (re-verified 2026-09-19; the one surviving mention is a stray doc
comment at `shekyl-types/src/lib.rs:313`, recorded for the wallet lane).

**Quarantine-then-delete, not delete-someday (ratified; discharged by the deletion).**
The live risk was never that the targets lingered — it was that the **new** principal
surface would accrete a dependency on them (an `import StakeInstance`, a `tier` field)
and re-entrench them, making the rule-15 removal harder. With the symbols deleted,
"a method carrying `claim` / `tier` / `StakeInstance` is wrong by construction" (§0)
is enforced by the compiler; the build-time guard Round 1 ratified as the fallback (a
`clippy.toml` `disallowed-types` entry or a module-boundary import test) was never
needed and does not exist.

## 4a. PR-decomposition sketch

A1 froze the §2 signatures; PRs filled bodies in place. Bundled by **validation surface**
(rule 119), not by method topic. Each row leads with its current status and date; the
dated chain beneath it is the record (rule 194 §3), not the present state.

| PR | Scope | Validation surface | Gate |
|----|-------|--------------------|------|
| **PR-P0** *(this doc)* | Round-1 ratification: DQ closes, frozen signatures, GF defaults as *directions*, GENESIS_TX_WIRE_FORMAT Q11 doc-sweep | design | **LANDED 2026-07-01** (Round-1 ratification; the Q11 sweep in DQ1) |
| **PR-P1** | `shekyl-staking` **Tier-A** deletion (`registry.rs` / `rewards.rs` / `entitlement.rs`) | removal (rule 15) | **LANDED** — the whole crate went with PR #232 (2026-07-02; DQ6) |
| **PR-P2** | `stake_in(amount)` — ordinary principal→`P` transfer; **end-test = `P` dual-scan recognizes the funded output** (GF-2, real end-test not a unit stub) | ordinary-transfer + dual-scan boundary | **REJECTED 2026-12-09, deleted (as of 2026-12-10, on `feat/single-stake-entry`)** — the funding is `stake`'s, one output to the persona it stakes (`SINGLE_STAKE_ENTRY.md` SV-Q1); the dual-scan end-test stays on `persona_payment_destination_is_recovered_by_p_dual_scan`. UPDATE 2026-12-10: was "**LANDED — Engine + RPC + CLI (as of 2026-08-26).**" Engine body landed earlier under the frozen signature; WI-RPC-5 promoted `Engine::stake_in` to `pub` and exposed it as wallet-RPC `stake_in` + the CLI command (GF-7 change-co-presence disclosure on both, per the gate-6 residual — see FOLLOWUPS). UPDATE 2026-08-26: was "frozen contract only; first unblocked code cut" |
| **PR-P3** | `fund_bond`/`join_market` — drive built `AssembleBond`→`PBoundBytes` + submit | JoinMarket bond-post | **LANDED** — `StakeFacade::first_stake` ([`stake_facade.rs`](../../rust/shekyl-engine-core/src/engine/stake_facade.rs) L196) drives `AssembleBond` → `PBoundBytes` + submit; wallet-RPC `stake` shipped with PR #332 (staker activation; `docs/api/wallet_rpc.yaml` census), the `StakeFacade` door frozen 2026-09-02 (`6a465cbfa6`); JoinMarket verify at [`bond_post.rs`](../../rust/shekyl-archival-retention/src/bond_post.rs) L225. (Round-1 grading: lightly gated on transport/FFI wiring + activating the inert driving path — discharged) |
| **PR-P4** | ~~`partial_release`~~ *(REJECTED 2026-09-20 with `HoldingsUpdate`, §5.3)* + `release` — NEW `StakeEngine` bond-debit ops | bond-debit wire + release cooldown | **LANDED and REACHABLE (PR-C, 2026-09-03): `unstake` (the `Release` post) + `collect_unstaked` (the terminal sweep), wallet-RPC + CLI. UPDATE 2026-12-10 (`SINGLE_STAKE_ENTRY.md` SV-Q5): `unstake` no longer posts; it saves the stop and takes the onion down, and the cadence posts the `Release` once the cooldown ends. There is no `HoldingsUpdate` producer to build (§5.3 — the kind is REJECTED); the open producer is `Reinstate` (§5 item 2).** *Dated chain:* **Re-graded 2026-08-25 (Round 2): the `Release` POST is unblocked; the composed `release()` method is not.** All three Round-1 blockers were re-checked at source. (1) *non-JoinMarket connect-path code* — **discharged**: `verify_release_bond_post` ([`bond_post.rs`](../../rust/shekyl-archival-retention/src/bond_post.rs)) and `release_connect` ([`bond_connect.rs`](../../rust/shekyl-archival-retention/src/bond_connect.rs)) both exist with a full error set; `PostKindNotJoinMarket` now guards only the JoinMarket verifier, and gate-6 §12 records the landing (PR #303 `HoldingsUpdate`/`Release`, PR #307 `Reinstate`). (2) *`bond_spend_pk` debit-auth verify* — **built, and it moved; it did NOT dissolve.** **Corrected 2026-08-26** (this row previously read "dissolved by design, not built", which was wrong and is the dangerous direction — see below). What SA-2b changed is *where the authorizer travels*, not whether it is required: `bond_wire.rs` forbids `bond_spend_pk` **on the vin** for non-JoinMarket kinds (a vin-carried key would be a forgeable self-assertion), and authorization is instead the surface-A `pqc_auths` slot — whose pubkey consensus **pins against the record's committed `bond_spend_pk`** in `archival_cold_authority_pin` (renamed 2026-09-11 from `archival_debit_auth_pin`; the selector now lives in Rust as `requires_cold_authority`), run before the `Release` semantic verify. That function is explicit that the identity key never substitutes ("record's COMMITTED `bond_spend_pk` — never the identity key `P_pubkey`"; a record committing no key authorizes nothing — fail closed, not identity fallback). `verify_release_bond_post` taking no signature operand is therefore a statement about the *Rust* verifier's scope, not about the authorization requirement. The row's parenthetical "sign `bond_spend_sk`" is accurate in substance and was retired only as wire-shape wording. **Why the correction matters beyond tidiness:** `ARCHIVAL_CHALLENGE_MECHANISM.md` §hot-key closes its serving-host compromise accounting with "debit/Release under cold `bond_spend_pk`" — that line is *load-bearing* and *still true*. Had "dissolved" been believed, the natural next edit would have retired a premise that is in fact the only thing keeping a compromised serving host (which holds the identity hybrid `hybrid_sign`, and so can produce Auth-P) from authorizing a collateral-draining exit. (3) *gate-6 R4 GF-4/GF-7* — **constrains a different leg**: GF-7's verdict was withdrawn in full (2026-07-23) and R4's remaining item is F-D2's unbuilt `P`-value-out **drain-send subsystem**. §1's leg table already says bond collateral returns via the gate-4 `Release`, **not** the drain. **So the boundary is: post producer buildable now; `release()` — which composes post + drain — stays gated on R4 with PR-P5.** **UPDATE 2026-08-26 (merge from `dev`): PR-P5 LANDED** (engine `submit_drain` + the WI-RPC-5 `drain_to_principal` façade + wallet-RPC/CLI), and its row records that the emission leg and the gate-6 §12.9 ratification landed with it — so the external gate this clause named is **discharged**. What remains before `release()` is this lane's own work, not another subsystem. **UPDATE 2026-08-26: slice 2b LANDED in this PR** — `AssembleRelease` now assembles the whole persona-bound exit (typed `P`-space funding, payout to `P`'s own base address so the return never draws the P↔principal edge, and the surface-A `pqc_auths` slot signed under `bond_spend_pk`, which is what `archival_cold_authority_pin` pins). What is left is **slice 3's walk**, which must observe the wipe, the funded gate, and the seal-then-act crash ordering, and which lands as its **own PR** (ruled 2026-08-26) so a red walk can never be softened to unblock the producer sharing its branch. **SPLIT RATIFIED 2026-08-28, and the split is why this row no longer says "regtest":** the three named observables are all engine-level by nature — actor state, outcome enums, persisted store — and a daemon in the loop would obscure rather than reveal them, so slice 3's walk is an **engine walk** (`engine/retire_walk.rs`, `#[cfg(test)]`, driving the real `pscan_sweep` over a synthetic `BlockSource`). It asserts all three: the wipe and the funded gate through `persona_canonical_id` (a *different* handler reading the same `held` map, so the walk never grades `retire_bonded` by the enum `retire_bonded` returns), and seal-then-act by crashing at the seal and restarting from what it left — bite-verified by hoisting `dispatch_retires` above the seal, which turns it red. What the engine walk **structurally cannot** judge is that *the bytes we assemble are the bytes consensus accepts*: it never encodes a `Release` at all. That is the **daemon walk**, registered separately; `RF-D9` is the precedent — a wire that round-tripped in Rust and had never been through the C++ oracle. It was blocked on the Release submit fact set until 2026-08-29; the engine dispatch seam and the walk then landed together as PR-B (see the update below). **UPDATE 2026-08-29: that blocker is discharged — the Release submit fact set LANDED** (`DAEMON_SUBMIT_VERDICT.md` §8.7.1.1; `shekyl-daemon-rpc`'s battery dispatches `verify_release_bond_post`), so native `/submit_transaction` no longer refuses `Release` as `Malformed`. Two consequences this row must carry. **(1) The `bond_spend_pk` clause above is now enforced on two paths, not one, and by ONE function:** this row's correction — that SA-2b moved *where the authorizer travels*, not whether it is required — became load-bearing the moment a second verifier existed, because the obvious way to write the submit battery is to copy the credit arm's BP5 identity-key pin. It is not: the identity key is the one a compromised serving host holds. `archival_debit_auth_pin` was therefore lifted out of `blockchain.cpp` into `shekyl-archival-retention::debit_auth_pin`, C++ calls it over FFI, and the submit battery calls it natively — one copy, so the two paths cannot drift on the predicate this row already records as the only thing standing between a compromised serving host and a collateral-draining exit. **(2) The reachability gate is NOT lifted.** Two of its four conditions still hold: no RPC method, no CLI verb — the third, "nothing dispatches the assembled bytes", was narrowed (not lifted) by PR-B to "nothing user-facing dispatches": `Engine::submit_release` is `pub(crate)` and its only caller is the `#[cfg(test)]` daemon walk. What the 08-29 landing changed is only that a dispatched Release would now be *accepted* rather than refused — which is exactly why the walk that judges those bytes was the next slice and not a later one. **The reachability gate is NOT lifted by any of these:** no RPC method, no CLI verb, `unstake` RESERVED — lifting it is the RPC/CLI + composed-verb work (the submit fact set landed 2026-08-29, the dispatch seam and daemon walk landed with PR-B, and none of them lifted those conditions), which is why `IMPLEMENTATION_INDEX.md` and `docs/api/wallet_rpc.yaml` correctly still hold it closed. Nothing on this path is reachable from RPC or CLI — that unreachability is now the only thing standing between a built-and-walked exit lane and an irreversible path, so it is load-bearing rather than incidental. **UPDATE 2026-09-02 (PR-B, #601): the dispatch seam + the daemon walk LANDED, and neither lifted the gate.** `Engine::submit_release` (`release_dispatch.rs`, `pub(crate)`) is the claim/drain sibling seam — record facts fetched as one bound read view over the wallet's daemon, re-bounded for the read (RT-W12; the persona-isolated second connection is refuted) (`fetch_claim_source_for`), readiness refused via consensus's own predicates *before* any curve-tree work, the canonical P-lane floor fee (no knob), sweep-all funding through the bond path's own sweep body, `AssembleRelease` in the actor, a `PendingRelease` sealed persist-before-dispatch (**`PENDING_POST_VERSION` v8 → v9**, rule 142: the exit is deliberately NOT a `PendingBondPost` — it draws no decorrelation offset, so it must not enter WI-3's due-check, and its confirmation observable is its reservation settling, `remove_settled`, not a pscan match), then the posture→submitter choke point. The **daemon walk** (`e2e_release_accepted_and_connected`) drove that production seam against a real daemon and ran GREEN first live run: submit-accept (the §8.7.1.1 UB battery admitted the wallet-built 28 KB exit) plus block-connect (the record row read back **present with `bonded_total == 0`** — presence plus zero, the connect's own write, observed as a transition from the pre-submit floor balance). The walk runs on the **genesis schedule with the cooldown predicates vacuous by design** — the persona never serves, so `release_cooldown_elapsed(None,_)` and `slashes_settled_through(_,None)` are both true; this is the only faithful cheap point (a served persona's exit waits on the slash watermark, which advances `CHALLENGE_RESOLUTION_BLOCKS` = 10 000 *blocks* past the anchor epoch's close — the SEB lever never shortens it, and at a levered SEB the L16 pin `RELEASE_COOLDOWN_EPOCHS · SEB > CHALLENGE_RESOLUTION_BLOCKS` inverts — *that parenthetical SUPERSEDED 2026-09-30, DRS-E4: the grace is `SLASH_GRACE_EPOCHS · SEB`, the lever scales it and the pin is `RELEASE_COOLDOWN_EPOCHS > SLASH_GRACE_EPOCHS` on every schedule; the served exit is still not cheap, because the watermark needs an epoch's observations settled, which the unserved walk never produces*), so **"the walk ran" must never be read as "the served-exit arc is covered"** — the cooldown/watermark/interval-log arms are PR-A's unit battery. The retire-on-a-real-chain arm goes to PR-C by the recorded conditional (it rides PR-B only if the SEB lever made it cheap; it does not — the watermark is block-denominated). Producer prerequisite, and the reason this is not a one-PR item: the wallet held **none** of four verify operands — `record_bonded_total`, `record_bad_interval_count`, `last_served_epoch`, `last_settled_slash_epoch` — so a producer could only have assembled blind. The bond-record read path lands them first (this PR). **Corrected 2026-08-26: this row first said *three*, omitting `record_bad_interval_count`; the count guards the `IntervalLogFull` arm and its absent reading (`0`) is the permissive one, so the omission was the kind that does not announce itself.** **UPDATE 2026-09-03 (PR-C): the reachability gate is LIFTED — the composed verb landed as TWO named actions on `StakeFacade` (per #598's freeze), wallet-RPC + CLI.** `unstake` = the irreversible post (engine-resolved first live-bonded slot — the wire never names a slot, the `first_stake` precedent; a multi-bonded wallet re-invokes); `collect_unstaked` = the terminal sweep (engine-resolved first exited slot with a pool; reply carries `{swept, remainder}` — remainder `0` is the completion fact). **A single overloaded verb was REJECTED, and the rejection is design, not style: a verb overload is an ergonomics question until its resolution ladder can fall through to an irreversible action — with persona A exited (payouts immature) and persona B still bonded, a "finish A" call would fall through and post B's irreversible exit, firing exactly when caller mental model and engine state have diverged; multi-bonded is the routine rotation-while-bonded state, so the fallback is a trap. The sweep also could NOT land on `drain`: its active-persona resolution is a firewall pin and the collected persona is routinely not active — routing through it would have deleted the pin.** The wallet-RPC contract records the RESERVED→shipped reconciliation verbatim (`wallet_rpc.yaml`, the PR-C census block; codes `-29513..-29527`, the released-vs-held dispatch dispositions on distinct codes because they demand opposite client behavior). **THE FINDING PR-C DISCHARGES (lead: green coverage is not reachability):** the funded retirement gate (`dispatch_retires`) had **passing coverage and zero production reach** — emptying a slot needs payment = exactly `spendable − fee`, the fee is an internal quote over a live daemon estimate (never a parameter, never exposed by any read), `get_drain_balance` is gross-of-fee, and the normal exit arc always leaves outputs on the slot (BondPostChange, then the payout pair) — so the state the gate fires on was producible only by the retire engine walk's synthetic constructions (#575). *A test that constructs a gate's trigger state proves the gate works and says nothing about whether the state is reachable* — rule 47 at the state level. The fix is the sweep's shape: `DrainIntent::TerminalSweep`, reachable only under a `TerminalExitObserved` witness (minted solely from the observed-exit seal state; the seam re-resolves and refuses divergence), with the pass's payment an **output of selection** (`Σ selected − fee`, `select_for_sweep` — zero change by construction, the T-DS-6 two-output principal split firing on a produced state for the first time). **§12.3 carve posture:** `drain_amount.rs` (the F-D1 M1 guarded amount stage) is UNTOUCHED — the sweep never runs it; the per-output amounts are read where they already legitimately live (the select stage, still lineage-blind, M1 arm re-verified). The total-shaped amount is accepted BY DESIGN for a persona whose terminal exit is already public: CT keeps the amount off the wire, the collateral magnitude is public via the record delta, and F-D2 shaping is impossible here because exactness is the sweep's purpose — the funded gate needs zero and a shaped amount leaves dust forever (the named `-29525` residual). **What the exception concedes, stated completely (steering's countersign question, answered 2026-09-03):** the swept sum is collateral + residue, and the sum's components are already public per-`P` — the collateral via the record delta, and the reward component via the loud cleartext emission mints (`reward_P(E)` is §18.10 publicly-derivable) — so the marginal *value* disclosure of a total-shaped sweep is only the system-drawn funding cover (a bounded random draw; the `stake_in` cover discipline). The residual that IS conceded is *linkage*: the collected total becomes per-`P` predictable (collateral + derivable rewards ± cover noise − fees), which concedes the off-chain amount-matching channel — the §12.3 class — for this one terminal figure. Bounds, marked by kind: two are STRUCTURAL — the sweep transaction itself is unattributable on-chain (F-W10: unenumerable spend set, CT amounts), so the channel requires an adversary observing a principal-side amount off-chain and matching it against `P`'s public record + reward history; and amount-shaping relocates to its natural home, the principal side's subsequent ordinary transfers (the F-D2 UI default's territory), since no shaping is possible at the sweep itself without stranding dust and holding the retirement gate forever. The third — the cover draw's range blurring the match against the population of predictable per-`P` totals — is a magnitude claim and is **UNMEASURED here**: the neighbouring GF-7 measurement found its parameter cover-blind at the scale it was checked, so this bound is recorded as assumed, not established, and a measurement (draw range vs. per-`P` total spacing) is what would establish or retire it. This is a conscious, recorded exception scoped by the witness type, presented for countersign in PR-C review with its residual named, not silently assumed. **The retire-on-a-real-chain arm landed as the composed-arc walk** (`e2e_unstake_collect_retire_composed_arc`): the product façades drive post → connect (row present, `bonded_total == 0`) → observed exit + payouts → one-pass sweep (remainder `0`) → `NothingLeft` → rotation moves active away → claim-window expiry on-chain → funded-gated retirement observed through a different handler (`persona_canonical_id` refuses) with the chain row outliving the wallet-side retirement. The `SHEKYL_SETTLEMENT_EPOCH_BLOCKS = 2` lever is legitimate for THIS wait because claim-window expiry is epoch-denominated (the lever's own unit) and the persona never serves — the block-denominated slash watermark this row's PR-B caveat protects is untouched. **Sibling scan (green-coverage-without-reach, owner: this lane):** still exercised only synthetically — the retire token-corroboration deferred-durable arm (a low-claiming tip), the crash-at-seal restart (crash injection is engine-walk-only by nature), and `SkippedActive` (production-reachable but not walk-observed; the composed walk rotates away before expiry). None gates funds; recorded here so the class stays visible. **Residue:** `release_readiness(P)` deferred on the persona-addressing blocker (FOLLOWUPS); the dispatch-driver recovery slice is now user-visible as `-29522` with no recovery verb (FOLLOWUPS, security-coupled, deliberately not pulled in). Rule 142 non-trigger: no persisted-wire change — `PENDING_POST_VERSION` v9 at PR-C (v10 since PR #663's Unbond→Release rename, 2026-09-09). |
| **PR-P5** | `drain` — NEW `StakeEngine` `P`-spend op → `PendingTxEngine`, multi-tx | reward-output spend | **LANDED — Engine + RPC + CLI (as of 2026-08-26).** The engine send path landed as `submit_drain` (persist-before-dispatch, engine-pinned destination per T-DS-3); WI-RPC-5 added the public `drain_to_principal` façade (no slot/fee/destination arguments; live-active-persona only; DS-4 reserve gate intact) and exposed wallet-RPC `drain` + `get_drain_balance` + the CLI commands. UPDATE 2026-08-27 (PR #572): the confirmation/prune driver is **half wired** — a drain (and an emission claim) that CONFIRMS now releases its seal, retired against its reserved inputs leaving the wallet's live funding set, and the seal carries a reservation-release generation so a stale assembly cannot be sealed against inputs a retired record already spent. **Terminal-reject prune and byte-identical resubmit remain open** (FOLLOWUPS): a transaction the network rejects terminally never spends its inputs, so it never settles and holds its one-live gate shut; a stall alarm names it in the operator log rather than leaving it silent. UPDATE 2026-08-26: was "blocked — reward-emission leg + gate-6 R4 GF-4"; the emission leg and the gate-6 §12.9 ratification landed in between |
| **PR-P6** | query surface (View structs); `bonded_holdings`/`release_readiness` read public cache; `drainable_balance` = `StakeEngine` scalar | owner-grade projection | **PARTIALLY LANDED** — `staking_read_view` (wallet-RPC `get_staked_balance` / `get_staked_outputs`) and `drain_balance_aggregate` (`get_drain_balance`) shipped; `release_readiness` deferred on persona addressing ([`FOLLOWUPS.md`](../FOLLOWUPS.md)); `principal_stakes()` owner-local and RPC-forbidden by DQ5 (`get_stakes` REJECTED in `wallet_rpc.yaml`) |
| **PR-P7** | `shekyl-staking` **Tier-B** deletion (`StakingMeta`/`LockTier`/`TierTable`) after consumer migration | removal (rule 15) | **LANDED** — deleted with the crate, PR #232 (DQ6) |

Forward-actions (A5), all discharged: DQ3 and DQ4 closed at gate-6 §12.9
(2026-07-16); Tier-B deletion landed with PR #232.

## 4b. Discipline citations (which principle binds which decision)

| Decision | Binding principle | Why |
|----------|-------------------|-----|
| DQ1 retire `C_stake`/band; retire reopen-pointer | **rule 16** + **rule 21** | inherited-from-own-prior-design flow contradicting the rebased threat model is *migrated, not rationalized*; the reopen-pointer is retired with a named reopening criterion, not kept as pre-provisioned flexibility |
| DQ1 amount hidden by base transfer, not `C_stake` | **rule 00 priority-2** | privacy is the firewall/indistinguishability property, not a redundant amount-hiding artifact |
| DQ2 orchestrator holds no secrets; `P`-legs in `StakeEngine` | **rule 36** + **rule 00 priority-1** | `P.view_sk`/`bond_spend_sk` stay in the owning actor; only assembled signed txs / constructed vins / views cross |
| DQ3/DQ4 re-gated at Round 1 with reopening criteria, then closed at gate-6 §12.9 | **rule 21** (via **rule 126** A5) | reject-now-with-reopening-criteria over pre-provisioned flexibility; the gate-6 R4 round then ran and closed both |
| DQ5 queries return Views; `principal_stakes` RPC-forbidden | **rule 36** + **rule 00 priority-2** | the P↔principal edge is the one firewalled surface; secret computation returns a scalar |
| DQ6 delete dead staking stack; migrate live tier consumers | **rule 15** + **rule 16** | delete Tier-A dead code now; migrate Tier-B claim-era inheritance, don't build on either |
| §2 frozen signatures / NOP bodies | **rule 126** A1 | freeze the contract; body-replacement in place, no signature churn |
| §4a bundling by validation surface | **rule 119** | ordinary-transfer / bond-wire / reward-output are distinct validation surfaces |
| §0.2 projection-and-gate over `P`'s FSM; witness-typed actions | **rule 05** + **rule 118** | orchestrator is a read-model + validity gate, never a driver; bad states unrepresentable via `P`-FSM-state tokens (the built `RetirementWitness`/`PersistedBondTicket` pattern) |

## 5. Gates — as they resolved

**Determination (Round 1, 2026-07-01): the design closed then, and it was not gated on
the FSM/sim.** Grounded against `dev` (correcting the coarse "blocked on the FSM pin"
framing):

- The reinstate/release **FSM design is pinned** — [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md)
  P2B-1..P2B-7 closed: the 4-state graph, the `post_kind`s then on one
  `txin_archival_bond_post`, custody-as-consensus-balance, the supply-conservation law,
  the cooldown-vs-`W` asymmetry, and the friction pins. *Records-was of that
  2026-07-01 close:* "all four `post_kind`s" and a per-shard cooldown.
  `HoldingsUpdate` is **REJECTED 2026-09-20** — three live kinds, byte 3
  `InvalidPostKind` — and the per-shard cooldown's subject went with the drop
  (§5.3.2 rows 1 and 3). The whole-bond `Release` cooldown is the exit gate.
- The **sim reconciliation that gated the seal is CLOSED** — the R-3 age-stratified
  bond-mobility reconciliation was run, adversarially stressed, and **sealed 2026-06-16
  with zero parameter change** (genesis `c2` cleared all three seal gates; the deep-band
  floor held at `r_target_deep = 6`; [`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md)
  §L18). **This surface is not waiting on more sim.**

So the DQ closures rode on already-pinned substrate. The three gates Round 1 named,
each with its resolution:

1. **Gate-6 R4 firewall — RESOLVED 2026-07-16 (gate-6 §12.9 RATIFIED).** GF-4's
   output-count discipline is retired as phantom (F-W10; DQ3 closes without a count
   rule), GF-7's verdict was withdrawn in full 2026-07-23 (not an open design question;
   DQ4), the exit seam re-homed to the principal↔user crossing, and GF-10's jitter
   bounds folded into the same round. Nothing here gates the drain; the R4 close items
   (F-D1 / F-D2 / the deletion PR / F-D5) are recorded at gate-6 §12.9 and landed.
   Authority: [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) §2.4/§2.5,
   §6 R4, §12.9.
2. **V3.0 connect-path CODE — the open item is the `Reinstate` producer.** Re-verified 2026-09-19 at
   `dev@6c41bf820` (first re-graded 2026-08-26, when PR-P4 slice 2 found the item's
   "only JoinMarket is implemented — `bond_post.rs` rejects any non-JoinMarket kind"
   premise had been retired by PR #303/#307 and never swept):

   - **Three verify arms exist** (re-read 2026-10-05) in
     [`bond_post.rs`](../../rust/shekyl-archival-retention/src/bond_post.rs):
     `verify_join_market_bond_post` (L225), `verify_reinstate_bond_post` (L146),
     `verify_release_bond_post` (L381). *Records-was of the 2026-09-19 read:* five
     arms, including `verify_holdings_update_add` and `verify_holdings_update_drop`;
     those two were deleted with the kind (PR #808). `PostKindNotJoinMarket` guards
     the JoinMarket arm only; it is not a whole-module gate.
   - **`bond_spend_pk` debit-authorizer — BUILT and enforced**, not owed and **not
     dissolved**. **Corrected 2026-08-26**: an earlier revision of this sweep said
     "dissolved", which is wrong in the unsafe direction. SA-2b moved *where the
     authorizer travels* — `bond_wire.rs` forbids the field **on the vin** for
     non-JoinMarket kinds, and authorization is the surface-A `pqc_auths` slot —
     but consensus pins that slot's pubkey against the record's **committed**
     `bond_spend_pk`: `archival_cold_authority_pin`
     (`blockchain.cpp` L4430) calls the one
     Rust predicate, `shekyl-archival-retention::debit_auth_pin`
     ([`debit_auth.rs`](../../rust/shekyl-archival-retention/src/debit_auth.rs) L79;
     selector `requires_cold_authority`, L98), which states outright that the identity
     key never substitutes and that a record committing no key authorizes nothing. The
     cold debit authorizer is still the required key. See the PR-P4 row for why
     believing otherwise would erode a live security premise.
   - **GF-1 HKDF labels — landed** ([`archival_p.rs`](../../rust/shekyl-crypto-pq/src/archival_p.rs)
     L173–179: the `bond_spend` Ed25519 and ML-DSA-65 info-labels).
   - **Pin 4 — a ghost.** `has_archival_bond_shard` has **no occurrence anywhere in the
     tree** (re-checked at the pin). Whatever the read fix was attached to no longer
     exists under that name; the clause is retired rather than carried, and re-derived
     from the substrate if the underlying concern resurfaces.

   **What was owed here is now a deletion, not a gap (2026-09-20).**
   `shekyl-archival-bond-builder` has `build_join_market_vin` (L158) and
   `build_release_vin` (L310); `Reinstate` (né `Rebond`) and `HoldingsUpdate` have
   verify arms but no producer *[records-was at 2026-09-20; the `HoldingsUpdate` arms
   were deleted the same day, PR #808 — only `Reinstate`'s remains producerless]*.
   Under the **immutable-bond ruling** (§5.3) that
   missing producer is the correct end state for `HoldingsUpdate`, in **both**
   directions: there is no holdings-change transaction to build, because holdings do
   not change. The row therefore **flips from gap to deletion** — the verify arms are
   what get removed, not the builders that were never written. `Reinstate` keeps its
   place as the sole in-place record operation and still owes its producer; that half
   of the item survives. Authority: [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md)
   §8 for the original shape; §5.3 below for the ruling.
3. **Reward-emission leg — LANDED (with PR-P5, 2026-08-26).** The drain consumes reward
   outputs, so the leg had to exist first; it and the gate-6 §12.9 ratification landed
   together and `drain` shipped against them (§4a PR-P5). The C-1 ML-DSA check gated
   *verifying* the `Bonded→emit` path, never the bond-lifecycle connect paths
   ([`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md); C-1 = PR-E3 step 8).

**Landed state (2026-09-19; item 2 re-stated 2026-09-20; the funding re-stated 2026-12-10):** DQ1–DQ6 closed;
`first_stake` (which funds its persona since `stake_in` was REJECTED, 2026-12-09), `drain`, `unstake` and `collect_unstaked` shipped through
wallet-RPC and CLI (§4a); the query surface partially shipped (PR-P6). **What remains
open on this surface is the `Reinstate` producer (item 2 — its `HoldingsUpdate` half
is now a deletion under §5.3, not a producer owed) and `release_readiness` (PR-P6,
FOLLOWUPS).**

## 5.1 Round-1 entry questions & inherited carries (A5)

The Round-0-opened DQ set is **closed** (DQ1/2/5/6 at Round 1; DQ3/4 at gate-6 §12.9).
What Round 1 inherited, with each item's disposition:

1. **§3.1 cover contract — one shared derivation vs two-plus-a-KAT (the entry question).**
   Pin whether the cover's send path (`stake_in`) and scan path (`CoverDiscovery`) are **one**
   shared tagged-key constructor (sameness *structural*) or two functions asserted equal by a
   KAT (sameness *tested*, drift-prone). The **cover-amount entropy draw** wants the
   single-shared-derivation treatment specifically. This is the line between "unrepresentable"
   and "tested." **→ Resolved by the Round-1 opening read (§5.2): already structural
   (`shekyl-standoff` exists) — the obligation is *wiring*, not a constructor unification. (The
   `C_min` "gate" once noted here was a pre-sim phantom — retracted; see §5.2 Correction.)**
2. **Reward realization = drain-at-exit/rotation; there is *no* non-terminal sweep.** The built
   FSM treats **drain as terminal** (`Bonded`/`Slashed` → `Exited`, FSM-retool transition
   graph) — so a staker realizes returns by **draining-and-rotating** (new `p_slot`, gate-6),
   **not** a recurring in-place "sweep while still serving." This is deliberate: repeated
   non-terminal sweeps from one long-lived `P` to the principal build exactly the correlation
   trail GF-4 exists to prevent. Named so the §1 "reward sweep / terminal drain" leg is not
   mis-scoped as a standalone recurring method — the *only* realization primitive is `drain`,
   gated on `P` exiting.
   **Sim input (not just UX):** profit-taking = rotation, so **profit-taking cadence =
   persona-churn rate** — a **modeling input** to the pre-genesis-seal age-stratified
   bond-mobility reconciliation ([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §L18 / R-3),
   not a UX note: collect-in-place would hold one `P` indefinitely, drain-and-rotate cycles
   `P`s at a liquidity-driven cadence — different bond-age distributions, anonymity-set
   dynamics, and GF-7 load. Whoever re-runs the reconciliation must read "profit-taking =
   rotation" as an assumption, not rediscover it.
   **Second-order — co-triggered firewalls:** because every profit-taking drain **is** a
   rotation, the drain's timing and the persona-rotation firewall (per-`P` .onion / SOCKS
   isolation / sequential-succession break, 2d-2) fire on the **same event** and must be
   **jointly** uncorrelated, not merely independently well-behaved — if the drain timing
   and the new-`P` first-on-network appearance are each fine but *jointly* correlated
   (the new `P` surfaces exactly as the old `P`'s drain completes), that linkage is a gap
   the rotation firewall does not catch alone. It survived GF-4's count-rule retirement
   (DQ3): it is the network-layer seam, owned by the rotation round, not an
   output-count seam.
3. **Witness-typed signatures (§0.2 made concrete).** Round 1 pins the `P`-FSM-state witness
   set the frozen §2 signatures consume — e.g. `release(ExitedConfirmed)`,
   `drain(DrainableConfirmed)` (valid from `Bonded`/`Slashed`) — the sibling of the built
   `RetirementWitness`.
4. **G1a grace-window surfacing in the query read-model (DQ5).** The read-model should surface
   the slash-grace / challenge-failure-pending **cure window** (FSM-retool R4 **G1a**,
   priority-1 UX) — a principal-facing read of `P`'s observed `good_standing`, not yet in the
   DQ5 query set. Failure-mode UX (rule 82) for refused actions is a Round-1+ concern.
5. **Multi-`P` portfolio — explicit scope boundary.** This doc scopes the **single-`P`**
   lifecycle. Multi-`P` orchestration (rotation ceremony, portfolio-wide drain, cross-`P`
   hygiene per gate-6 §4 invariant 5) is **out of scope here**, deferred to the rotation round.

## 5.2 Round-1 opening read — §3.1 resolved by substrate (2026-07-01)

The two §5.1-item-1 substrate reads were run at source. **Result: the entry question resolves
toward "already structural, use it," not "unify two call sites."**

- **The cover-amount entropy draw already exists as a single shared derivation.**
  `shekyl-standoff::draw_cover_amount`
  ([`cover.rs`](../../rust/shekyl-standoff/src/cover.rs)) is the single source (the count-keyed
  `cover_dial_span_atomic` it once paired with is retired — see the SUPERSEDED note below), and
  the crate's
  own contract **is** the structural form: "the simulator, the published conformance vector, and
  (when the V3.0 funding flow is built) the wallet all import the **same** draw, so 'what we
  validated is what ships' holds **by construction rather than by vigilance**"
  ([`lib.rs`](../../rust/shekyl-standoff/src/lib.rs)). Pure-integer, golden-vector-pinned,
  build-float-free. So §3.1 is **not** a structural-vs-tested *choice* to make in the abstract —
  the structural form is built.
- **The output form is the standard construct/recover pair**, not a cover-specific type:
  `construct_output` ↔ `scan_output_recover_with_ml_kem_dk`
  ([`output.rs`](../../rust/shekyl-crypto-pq/src/output.rs) L253 / L867), round-trip
  byte-identity KAT'd (`scan_output_kat.rs`). The cover rides it like any output — confirming
  §3.1's no-special-field at the code layer.
- **The obligation *was* wiring, and it is done (2026-07-21, PR #350).** `draw_cover_amount`
  has its production consumer: `funded_with_cover` (`bond_orchestrator.rs`, the stake's
  funding since 2026-12-09; it was `Engine::stake_in` in `principal_stake.rs`, since deleted)
  imports `shekyl_standoff::draw_cover_amount` and sends `stake + cover`. The earlier "no production
  consumer yet" note is superseded. The discipline it named still holds — the funding's cover
  **must import `shekyl-standoff`, never an ad-hoc draw** — a discipline 2c-2b already encodes
  ([`ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md`](ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md): "`shekyl-standoff`,
  never an ad-hoc draw; the check forbids any inherited jitter", plus an RNG-degeneracy guard
  and `!Clone` unrepresentability tokens).

**Correction (2026-07-01) — the `C_min` "residual/gate" was a pre-sim phantom; retracted.**
The framing that stood here — a "2d-1 earnings-ramp `C_min` sizing" as the load-bearing residual
this thread waits on — elevated `C_min` (a **speculative planning variable written in
[`ARCHIVAL_COVER_DRAW.md`](../completed/ARCHIVAL_COVER_DRAW.md) *before the sim was run***) to a definitive
open gate. It is not one. The **definitive authority is the sim**
([`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md)), which took the design in a different
direction and does **not track a runway `C_min` at all**. What is actually determined:

- **The rung is pinned and fixed** — `ARCHIVAL_BOND_FLOOR_ATOMIC = 750_000_000 = 0.75 SKL`,
  gate-4 (const-asserted at `shekyl-engine-core/src/consensus_constants.rs:17`;
  ARCHIVAL_COVER_DRAW §2.3: "the rung size is **fixed**"). *This was the real
  determination — and it is done.*
- **The cover is `U(0, bond_floor)`, not a count-keyed window** — ⚠️ SUPERSEDED
  2026-07-21. The sliding-window `span(C)` cubic-smoothstep over the live-bond count
  (`cover_dial_span_atomic`) is **RETIRED** (`ARCHIVAL_COVER_DRAW.md` retirement notice;
  PR #349/#350): keying the draw to public chain state handed an on-chain observer the exact
  predictor the wallet used, and required a standing-bond-count aggregate that is not to be
  built. The production draw is now `cover ~ U(0, bond_floor)` = `U[1, COVER_RUNG_ATOMIC)` —
  strictly between 0 and one rung, **pure entropy, no on-chain input**
  (`shekyl_standoff::draw_cover_amount(rng)`). That puts the funded amount strictly between
  rung multiples, so a bond post can never be *proven* to be one.
- **There is no `C_min` floor constant.** ⚠️ SUPERSEDED 2026-07-21. The retired curve had
  `C_min = 1 rung` as a working-capital *runway* floor (the capital below which `P` re-links
  by re-funding from the principal, §2.2). That role does not bind the draw, because working
  capital is **supplied by the user on top** of the drawn cover — so the draw is only bounded
  by its unprovability role (`0 < cover < bond_floor`) and needs no runway floor of its own.
  **Downstream note:** any decision that relied on a *guaranteed 1-rung* working-capital
  floor from the cover (e.g. the P-lane exit-fee dominance assert) must re-derive — the cover
  now guarantees no runway; the runway is user-supplied. See the
  `ARCHIVAL_BOND_CONSTRUCTION.md` exit-fee-reserve marker.

So there is **no open `C_min` gate** on this thread. The cover-and-funding contract's
obligations were the **wiring** (`stake_in` importing `shekyl-standoff` +
`construct_output` — done, PR #350) and **DQ4's funding sources** (wired, next
paragraph) — both mechanism-built, neither waiting on a `C_min` number.

**Funding-regime confirmation (DQ4).** 2c-2b's SP-2.d *correction* confirms the two-regime split
this doc's DQ4 lean named: cold-start = **principal-funded** + ≥ 1-SEB-spaced + standoff-
decorrelated; steady-state = `P`-local fund-from-earnings ramp (≥ 2 settlement epochs). The
firewall *logic* is built + fixture-validated, and both real funding sources are now
wired: the principal side by `stake_in` (SP-2.d; PR #350, 2026-07-21; `first_stake`'s funding since 2026-12-09) and the `P` side by
the pscan funding ledger (`PFundingOutputRecord`, SP-2.e) that `sweep_funding_outputs`
consumes (§3 GF-4b).

**~~Convergence / "one author, three readers" / verify-when-2d-1-lands~~ — RETRACTED (see the
Correction above).** Those paragraphs built a "the whole thread converges on the 2d-1
earnings-ramp `C_min` sizing" edifice on the pre-sim `C_min` phantom — rigorous analysis of a
channel the definitive sim had already superseded. With `C_min = 1 rung` sim-supported and the
rung gate-4-pinned, there is no such convergence gate; the remaining work is the `stake_in`
wiring + DQ4's steady-state funding sources named in the Correction.

## 5.3 The immutable-bond ruling — lifecycle mechanics (ratified 2026-09-20)

**The ruling itself, and the reason it holds, are recorded in
[`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §"A bond is immutable for its
life" (doctrine) and [`V3_WALLET_DECISION_LOG.md`](../V3_WALLET_DECISION_LOG.md)
(2026-09-20, with the history line).** This section carries only what the lifecycle
surface has to do differently. It does not restate the rationale — but note that the
rationale *is* the protection, and a reader who arrives here proposing to re-add
in-place holdings mutation should read it there before writing code.

### 5.3.1 How holdings change, now that a bond cannot

**By persona rotation, under §10.1's two-active overlap.** The new persona bonds the
new set; the old persona releases and drains. Two events, two pseudonyms,
decorrelated — and the overlap is what makes it safe to do: it covers **serving
continuity** (the old persona keeps serving its shards until the new one is live) and
the **release cooldown** (the old persona stays slashable through it, so rotation is
not an exit-dodge).

This replaces a same-persona mutation with a cross-persona handover, which is the
whole privacy point: an operator who changes holdings authors one bond post under a
*new* pseudonym rather than an *n*-th update under an old one.

`Reinstate` (né `Rebond`) is the **sole in-place record operation**: zero-money,
post-slash, re-arming slashability on a record whose holdings it is forbidden to
change. Post-holdings must equal current.

### 5.3.2 The deletion set (rule 15 — enumerated here, deleted under separate authorization)

**Enumerated in the record so the deletions are a known set rather than a discovery.**
No code moves in the PR that records this ruling; each deletion is separately
authorized. *(UPDATE 2026-10-04: the doc-side rows landed in the `HoldingsUpdate`
documentation sweep and are marked per row; row 5 was refuted at code and is
recorded as such rather than struck; rows 7–8 were found by the sweep and are
enumerated, not ruled.)*

| # | Subject | Site / authority | Note |
| --- | --- | --- | --- |
| 1 | **`HoldingsUpdate`, both directions** — wire forms and verify arms | `BondPostKind::from_u8(3)` is `InvalidPostKind`; verify/connect/pop/FFI deleted | **LANDED** PR #808 — the kind is unrepresentable, not just producerless |
| 2 | **Mid-epoch add-activation bookkeeping** — the *add* half of P2B-7 **Pin 5** | `ARCHIVAL_CHALLENGE_MECHANISM.md` §"Pin 5" | **LANDED (doc-side, 2026-10-04, `d02586b1bd` / `5f0c3a4ab6`)** — Pin 5 carries a dated update: the add half has no subject, bond birth is the only activation event, the drawability rule stands. The drop half of Pin 5 is a separate question and is not claimed here |
| 3 | **The per-shard drop anti-dodge** — P2B-7 **Pin 3** | `PHASE_2B_FSM_RETOOL.md` §"Pin 3 — slashable-when boundary" | **LANDED (doc-side, 2026-10-04, `5f0c3a4ab6`)** — **subsumed** by the whole-bond release cooldown. Pin 3 was explicitly *"the exact per-shard analogue of the `Release` cooldown"*; with no per-shard drop, the analogue collapses back into its original |
| 4 | **Drop-last-shard-rejected** | the same verify surface | **LANDED (doc-side, 2026-10-04, `0e629d3bd7`)** — **subject deleted** in `ARCHIVAL_BOND_GATE4.md`; there is no drop, so there is no last-shard case to reject |
| 5 | **`WSS` per-shard absence tracking** | `WALLET_SIDE_STORE.md` §6.2 | **REFUTED at code (2026-10-04, `6b8f9efd9b`); nothing owed.** As ruled: *collapses to "the record exists with `S`, or it does not"*. Read against code it does not: a slash erases **one shard** from a compact record while the bond continues (`SlashedHolding::Shard { add_epoch }`, `archival_slash_removed_holding_after`), so per-shard absence survives and the departure ledger stays per-shard. What the ruling removed is the **voluntary** cause; the gate's causes are now slash and `Release`. Recorded in WSS §6.2's 2026-10-04 update |
| 6 | **The `Rebond` → `Reinstate` rename** | this PR | **LANDED** PR #808 with the ruling rather than against it: equality, zero-money, HU REJECTED |
| 7 | **The add-epoch substrate** — `HeldShard::add_epoch`, the v6 `shard_add_epochs` column (`LMDB_SCHEMA.md`), and the `held_at_height` add-epoch bound | `shekyl-types` `archival/bond.rs`; `shekyl-archival-retention` `held_at_height.rs` | **ENUMERATED 2026-10-04, not ruled.** On the production join path there is no later add, so a shard written there stores the bond's join epoch and the per-shard field degenerates to a per-record one. That equality is the production path, not a type invariant: the field stays stored, and a codec may write a different add epoch. It still has readers — Pin 5's `E_add + 1` serve-credit count and the slash log's per-tenure row — so this is a *collapse-to-record-field* candidate, not a deletion; whether the collapse is worth a layout change is a store question (`DAEMON_REDB_STORE.md` for the redb side) |
| 8 | **Production `bond_duration(age)`** — the retention-commitment horizon that gated the per-shard drop | `shekyl-archival-retention` `bond_duration.rs` | **ENUMERATED 2026-10-04, not ruled.** No production consumer (only its own tests call it); the predicate it realized has no subject. Delete, or keep as the frozen integer artifact of the sim's `bond_duration` — either way the age-realization invariant it documents stays live through `shard_age_milli` in the reward path |

### 5.3.3 Residuals — named here so they are not discovered later

- **Claims remain the one repeatable class.** Accrue-then-rare-claim, with
  decorrelated timing. Folding into exit is an **offered zero-leak default, never
  forced** — an operator who wants earlier liquidity may take it and pay the
  observability.
- **A pure shrink pays the cooldown.** An operator who only wants to *reduce*
  holdings still rotates, and so still waits. **Recorded as intended, not as a
  defect:** it prices deliberate sizing, and the alternative is a cheap shrink path
  that is exactly the incremental stream the ruling exists to forbid.
- **New-shard coverage is market-pulled**, with the Foundation complete-tree floor as
  backstop. This is the one place the ruling has a measurable open question, and it is
  **one economics-sim row: the pull latency for a fresh shard** — how long a newly
  frozen shard waits for market coverage when no operator can incrementally add it.
  Carried in [`FOLLOWUPS.md`](../FOLLOWUPS.md).
- **TJ-7 (sybil-per-shard) is orthogonal.** This ruling **claims no credit there** and
  does not weaken or strengthen it; a reader reconciling the two should treat them as
  independent.

## 6. References (authoritative — reference, do not restate)

- [`PHASE_2B_FSM_RETOOL.md`](PHASE_2B_FSM_RETOOL.md) "Admission shape" (tx-legs), P2B-4
  (`P`-state FSM), P2B-1..9 (FSM authority; P2B-7 — the `HoldingsUpdate` genesis pin
  as posed, re-derived 2026-10-04 against the kind's rejection).
- [`ARCHIVAL_PRUNED_DAEMON_MODE.md`](ARCHIVAL_PRUNED_DAEMON_MODE.md) `PDM-Q6` / `PDM-Q12` /
  `PDM-Q-F32` (the archival good, the shard unit, the retired freeze — §0) and
  [`WALLET_SIDE_STORE.md`](WALLET_SIDE_STORE.md) `WSS-Q1` / `WSS-Q8` (`P`'s serving
  store and its erasure gate).
- [`ARCHIVAL_BOND_GATE4.md`](ARCHIVAL_BOND_GATE4.md) (bond wire, `post_kind`, `bond_spend_pk`,
  Slash/Release §4.2–§4.3, ~~HoldingsUpdate §4.4~~ REJECTED 2026-09-20; §8 connect-path
  checklist).
- [`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) §2.4/§2.5 (GF-4/GF-7), §6 R4,
  §9.4/§9.6 (`ArchivalPKeys`, secret-locality).
- [`ARCHIVAL_TIMING_CONSTANTS.md`](ARCHIVAL_TIMING_CONSTANTS.md) (cooldown / delay floors; §7
  wallet defaults).
- [`STAKER_ARCHIVAL_SIM.md`](STAKER_ARCHIVAL_SIM.md) §L18 (R-3 sim reconciliation sealed
  2026-06-16, zero param change). *Records-was:* the seal's subject, the
  age-stratified drop-lock, is **REJECTED** with the drop (2026-09-20, §5.3.2
  row 3). The seal is not a live friction model.
- [`REWARD_EMISSION_LEG.md`](REWARD_EMISSION_LEG.md) / [`REWARD_EMISSION_VIN_PLAN.md`](REWARD_EMISSION_VIN_PLAN.md)
  (the emission the drain is downstream of; ML-DSA hard gate).
- Code reality (re-verified 2026-09-19 at `dev@6c41bf820`): [`stake_engine/`](../../rust/shekyl-engine-core/src/engine/stake_engine/),
  [`archival_p.rs`](../../rust/shekyl-crypto-pq/src/archival_p.rs),
  [`bond_post.rs`](../../rust/shekyl-archival-retention/src/bond_post.rs),
  [`engine/mod.rs`](../../rust/shekyl-engine-core/src/engine/mod.rs),
  [`shekyl-wire/transaction.rs`](../../rust/shekyl-wire/src/transaction.rs);
  `shekyl-staking` — deleted whole (PR #232, 2026-07-02; DQ6).
