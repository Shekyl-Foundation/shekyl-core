# Archival stake activation — the production first-stake path (Rounds 0–1)

**Arc / numbering authority:** [`ARCHIVAL_BOND_PR2_CHAIN.md`](ARCHIVAL_BOND_PR2_CHAIN.md)
§3.6. This is the **`(b) RPC stake entry`** co-gate named in the GF4b witness rule-21 note —
the production path by which a wallet **becomes a staker**. It is the **genesis front** for the
entire archival-`P` subsystem: nothing downstream runs in production until it lands.

**Status:** ROUND 0 (scoping) + **ROUND 1 (per-SA-DQ design, §5 — source-grounded; SA-R1-a/c/d
ratified, SA-R1-b ratified-with-crash-taxonomy, §5.7, 2026-07-18)**; built 2026-07-18 (§5.8). The entry it
built is replaced by [`SINGLE_STAKE_ENTRY.md`](SINGLE_STAKE_ENTRY.md) (RULED 2026-12-09): one `stake` verb that
funds and plans, SA-R1-b's sweep removed; SA-R1-a's intent open stays the path. Rounds
accrete in this one doc. **Process rule:**
[`126-sub-pr-design-discipline`](../../.cursor/rules/126-sub-pr-design-discipline.mdc) (the
first-stake bootstrap derives persona key material — getting the derive boundary wrong is a
privacy break, so the boundary is decided first). **Target: V3.0 pre-genesis** — it gates every
genesis-critical archival arm.

---

## 0. Why this is the front (the constellation of built-unwired pieces)

Verified at `dev = 40805d7d0` and at every open PR (#328/#329/#330): **nothing in production
sets `staking_enabled`.** `persist_bond_record` (`stake_persist.rs:147`) is the sole setter and
has **zero production callers** (all `#[cfg(test)]`/`regtest_e2e`); **no stake/bond RPC exists**
in `shekyl-wallet-rpc`. `spawn_stake_engine_if_staker` (`lifecycle.rs:779`, wired into prod
open) gates on `staking_enabled` (`lifecycle.rs:894`, `if !staking.staking_enabled { return
Ok(None) }`), so with the flag never set it always returns `None`.

Consequence: in production, **no staker → no StakeEngine → no personas derived → no scan → no
posts.** The whole archival-`P` production wiring is a **constellation of built-unwired
pieces**, each individually "landed" but jointly inert, all gated on this one front:

| Piece | State | Home |
|-------|-------|------|
| P-scan driver (WI-1) | wired, dormant (staker-gated) | PR #329 |
| Drain planner (`plan_drain`) | built, "no data source / no consumer yet" | PR #328 |
| Bond assemble | compile-blocked on the `SpentRecordsDurablyPruned` witness | GF4b §3.2 |
| SP-R0 GCs (arms #1/#2/#3) | scoped; production-inert until this front | [`ARCHIVAL_BOND_SP_R0_PLAN.md`](ARCHIVAL_BOND_SP_R0_PLAN.md) |

Landing any of these "green" while this front is missing freezes a **non-firing** piece and
reads its reopen line as discharged — the `pscan/mod.rs:28` fossil class. The SP-R0 doc's
**DQ-F** (fires-in-prod, CI-asserted) is the general counter, and it depends on *this* path
existing to drive the fire.

---

## 1. The design content — the first-stake chicken-and-egg

This is not a bullet; it is a real derive-boundary round. The knot:

- `spawn_stake_engine_if_staker` derives personas **only if `staking_enabled`** (`lifecycle.rs:894`).
- `staking_enabled` is set **only by `persist_bond_record`** (`stake_persist.rs:147`), atomically
  with the first `bonded_slots` entry.
- `persist_bond_record` precedes bond construction (`PersistedBondTicket`
  persist-before-use, consumed by 2c-2b `plan_bond_post`, né `sign_bond` — the
  vin is unsigned since SA-2b), which needs a **derived persona**.
- …which needs the engine spawned — back to the top.

**The break (source-anchored, not new architecture).** `spawn_stake_engine_if_staker` already
holds the transient `master_seed` at open. First-stake collapses onto **reopen**: derive the
first persona from the transient seed **outside** the `staking_enabled` gate, sign the bond,
`persist_bond_record` (flips the flag + writes `bonded_slots` atomically), then **reopen**
re-runs `assemble()` — now `staking_enabled` is true and the StakeEngine spawns for real.
`stake_engine.rs:26-28`: *"Lookahead-exhaustion and first-stake-mid-session collapse onto
reopen (re-runs `assemble()` with the transient seed); there is no re-auth/KEK machinery."*
The reopen friction's removal is a V3.x polish (`FOLLOWUPS:2026`), not part of this front.

The design work is **that bootstrap derive under the firewall's constraints** (Model D
derive-forward set, DQ1 isolation, the seed-lifetime trilemma) plus the **RPC surface** that
drives it — sign + `persist_bond_record` + the reopen handshake — reachable from
`shekyl-wallet-rpc`.

---

## 2. Round-0 questions (to work in subsequent rounds)

Two are **named genesis gates** this round must own (SA-DQ-4, SA-DQ-5); the rest shape the
mechanism.

- **SA-DQ-1 — the RPC surface + two hooks.** What method(s) drive first-stake (a `stake`/`bond`
  RPC), and how does the reopen handshake surface to the embedder (the WI-1 `Tenant` lifecycle)?
  Ties to `81-no-protocol-knowledge` (the user asks to stake; the protocol dance is hidden). The
  method **moves funds and creates a durable commitment**, so it (a) lands on the
  **restricted-method list** (`DAEMON_RPC_RUST.md` restricted mode — admin-only, rejected pre-C++
  in `--restricted-rpc`), and (b) needs an **idempotency guard**: a second `stake` call while
  `staking_enabled` is already true must not mint a second first-stake.
- **SA-DQ-2 — bootstrap derive *equivalence* (the real risk).** The bootstrap derive (outside the
  `staking_enabled` gate) and the normal derive (`spawn_stake_engine_if_staker`, inside it) must
  produce the **same persona** for the same seed + slot — else the wallet stakes under persona-A
  and then scans/operates under persona-B, and the bond is attributed to a persona it never
  watches → **lost**. Enforce by sharing the **one** derivation primitive (`derive_archival_p_keys`),
  never reimplementing — a make-bad-states-unrepresentable candidate. (The seed's live window
  widening by one sign is real but secondary; keep it inside the Model-D transient-seed
  discipline, never handed to the actor.)
- **SA-DQ-3 — the durable phantom window is persist↔broadcast-confirmation, not persist↔reopen.**
  Reopen is local and fast; the window that strands a phantom `bonded_slots` is the **network
  gap** — persisted-as-staker, first bond never confirmed on-chain. Name that window. **Synergy:**
  arm #3's SP-R0 **DQ-F fire fixture *is* an activation-induced persist-then-no-broadcast crash** —
  the two rounds **co-design that one fixture** rather than each inventing one; it closes arm #3's
  CI fire condition naturally.
- **SA-DQ-4 — own GF4b-2: the first bond's funding-input-count discipline (genesis gate).** This
  round **is** the `stake_in` site, so it **owns** how many inputs the first bond post reveals —
  a **priority-1 genesis gate** (`ARCHIVAL_GF4B_BACKING_LINEAGE.md:390-422`, `FOLLOWUPS:158-169`:
  "until `stake_in` lands, every bond post exposes the raw funding-input count"). The common-case
  first bond must consume **one** structured funding input (or an equivalent input-count
  discipline). This is **distinct** from *where the funds come from* (the cover / `C_min` /
  SP-7 / drain seam), which stays deferred — SA-DQ-4 owns the **count**, not the source; do not
  scope-and-punt the count.
- **SA-DQ-5 — GF-7: first-stake is the worst-case principal↔`P` linkage (genesis gate).** GF-7 is
  the load-bearing unlinkability gate — "genesis cannot ship until `P(link | T_obs)` under
  threshold" (`ARCHIVAL_BOND_2C_GF7_HOOKS.md:54/65`, GATE6 §10.12 S-1). First-stake is the **one
  moment principal and persona co-occur in a single operation** (the operator issues an RPC and a
  persona's first bond debuts on-chain), so its RPC→broadcast timing is exactly a `T_obs` the
  GF-7 model measures — plausibly the strongest linkage in the system. **The fork:** the GF-7
  decorrelation lives in the 2c-2b scheduler, which exists only **after** the engine spawns (i.e.
  after reopen; `ARCHIVAL_BOND_2C_GF7_HOOKS.md:35`). So **broadcast-before-reopen** (no scheduler →
  GF-7-exposed debut) vs **broadcast-after-reopen** (routes through the scheduler → GF-7-preserved,
  but the signed bond must be **held across the reopen**). The answer is almost certainly *hold
  across reopen, broadcast through the scheduler*; ratify it as a Round-0 pin, since getting it
  wrong breaks GF-7 at the persona's debut.

---

## 3. Cross-links

- Front for [`ARCHIVAL_BOND_SP_R0_PLAN.md`](ARCHIVAL_BOND_SP_R0_PLAN.md): SP-R0's arms sequence
  **behind** this round, each gated on the SP-R0 **DQ-F** CI fire condition (which this path
  makes drivable).
- Retires the **`(b)`** half of the GF4b rule-21 `#[allow(dead_code)]` on the five witness
  consumers (SP-R0 arm #1 retires `(a)`).
- Consumes the WI-1 (`#329`) scan driver and the persona-derivation driver
  (`spawn_stake_engine_if_staker`) — turns both from dormant to live.

---

## 4. Round-0 exit

The spine (the constellation front + the first-stake reopen break) is sound. The question set
now carries the **two named genesis gates** first-stake sits on — SA-DQ-4 (GF4b-2 input-count
discipline, owned not deferred) and SA-DQ-5 (the GF-7 broadcast-before/after-reopen fork) —
plus the three mechanism refinements (SA-DQ-1 restricted-method + idempotency; SA-DQ-2 derive-
equivalence; SA-DQ-3 the persist↔broadcast-confirmation phantom window co-designed with SP-R0
arm #3's DQ-F fixture). With those in the set, the round is **Round-1-ready** — the design pass
resolves the SA-DQ-5 fork and the SA-DQ-4 count discipline, both of which have a strong
proposed answer to ratify rather than an open space to explore.

---

## 5. Round 1 — per-SA-DQ design (source-grounded; enforcement-point-with-the-type)

Grounded at `dev` (three source sweeps, 2026-07-18). **Headline: most of the machinery already
exists** — the transient-seed discipline, the pure derivation primitive, the durable
`.wallet.pending` hold-across-reopen store, the GF-7 dispatch scheduler, and the phantom-vs-
confirmed reconcile verdict are all built. Round 1 is chiefly **composing them in the one safe
order**, plus two genuine new decisions (SA-R1-a spawn-gate, SA-R1-c ownership split).

### 5.0 The first-stake bootstrap, end to end (what the SA-DQs compose into)

The knot in §1 is tighter than "derive outside the gate, sign, persist, reopen": `sign`/
`assemble` live on the **actor** (need a spawned StakeEngine + `PersonaHandle`), `persist_bond_record`
needs the assembled **Engine**, and the seed is **transient** (borrowed in `assemble()`, dropped
at open-scope end — `lifecycle.rs:869-874`, confirmed). Sign-before-persist is *unrepresentable*
(the persist-before-use typestate has no ticket to sign against — `stake_persist.rs:70`,
consumed by value). So the bootstrap must run **inside a credentialed (re)open's `assemble()`
with the seed live**, in this order:

1. **`stake` RPC** (FULL wallet) arrives with the password + funding reference. The password is
   load-bearing, not UX: a mid-session wallet holds **no seed** (dropped at open), and only a
   credentialed open re-materializes it — this is why `stake_engine.rs:26-28` pins first-stake to
   **reopen**. Idempotency-guarded up front (SA-DQ-1).
2. Inside that (re)open's `assemble()` (`lifecycle.rs:689`, seed live): derive persona for slot
   `S` via the **one** primitive `derive_archival_p_keys` (`archival_p.rs:369`) — SA-DQ-2.
3. **Spawn the StakeEngine for `{S} ∪ lookahead`** *even though `staking_enabled` is still false*
   (SA-R1-a, the one gate change), so a `PersonaHandle` exists to assemble against.
4. **Sweep** the one `stake_in` funding output → **one input** (SA-DQ-4), **in-memory** — funding is
   validated *before* any durable staker state, so an insufficient-funding first-stake **fails closed**
   leaving nothing to reconcile (§5.7 W1).
5. **`persist_bond_record(S)`** (`stake_persist.rs:138`) → mint the `PersistedBondTicket` + flip
   `staking_enabled` + write `bonded_slots[S]` atomically, crash-safe. **This precedes sign** — the
   persist-before-use typestate (this section's intro): sign has no ticket to consume otherwise. The
   slot is now **durable-but-phantom** until confirmed (SA-DQ-3).
6. **Sign + assemble** the first bond (`AssembleBond`, consuming the ticket) → **persist the post to
   the durable `.wallet.pending` store** (`bond_orchestrator.rs:283-289`, written **post-sign**); it
   does **not** broadcast (SA-DQ-5).
7. `start_pscan` (already in the open path once staking) → the **bond** dispatch driver loads the
   pending post and **broadcasts it at its GF-7 offset** (`pscan/dispatch.rs:259-263,556`). No reopen
   #2 needed: the whole bootstrap completes inside the credentialed open.

### 5.1 SA-DQ-1 — RPC surface, seed re-materialization, idempotency

- **Surface.** One arm in the flat `handlers::dispatch` match (`handlers.rs:24-52`); no
  `stake`/`bond` method exists today. It mirrors `send::build_pending_tx`: `require_open_engine`
  → engine call. **No wallet-rpc restricted-mode exists** (that mechanism is the *daemon* RPC,
  `DAEMON_RPC_RUST.md:76-115`, a separate process). *(Round-0's "restricted-method list" pin is
  corrected here: wallet-rpc has no restricted map.)* **UPDATE 2026-09-07:** the capability-gate
  half of this pin is void — capability collapsed to `Full`-only (rule 23; decision log
  2026-09-07), the `CapabilityForbids` code `-29005` is RETIRED in `wallet_rpc.yaml`, and the
  explicit gate this bullet prescribed was removed from `lifecycle.rs`. `stake` needs **no**
  capability check: every open wallet is `Full` by construction (`from_envelope_byte` refuses
  any other mode byte before an engine exists).
- **Seed re-materialization = the reopen.** The method takes the **password** because first-stake
  needs the transient seed; it drives a credentialed (re)open carrying a first-stake intent, reusing
  the WI-1 `Tenant` lifecycle (close → open-with-intent). The reopen-friction removal is the V3.x
  polish (`FOLLOWUPS:2026`), not this front.
- **Idempotency (checkable).** `staking_enabled` is readable at the handler
  (`engine.ledger().staking.staking_enabled`, `mod.rs:1314` / `staking_block.rs:117`); a second
  `stake` reads it and refuses (`-29xxx`), and `persist_bond_record` is already slot-set-idempotent
  (`stake_persist.rs:117-119`). Enforcement: read-and-reject on the flag before any derive.

### 5.2 SA-DQ-2 — derive-equivalence (already structural)

`derive_archival_p_keys` (`archival_p.rs:701`) is a **pure function** of `(seed, net, slot)`
— no RNG/time/IO — **fixed-vector KAT-pinned** (`kat_archival_p_derive_v2_vectors`,
`rust/shekyl-crypto-pq/tests/kat_archival_p_derive_v2.rs:430`, a CI-run `#[test]`: derived output asserted `==`
`expected.out_hex` per `(seed,net,slot)`, over a corpus-hash-pinned `vectors.json`, with a
`--ignored` regenerator — a real input→output KAT that catches an algorithm
change, not just a determinism/property test), and `spawn_stake_engine_if_staker` (`lifecycle.rs:934`)
is its **sole production caller**. So bootstrap-derive ≡ post-reopen-derive is guaranteed by
construction. **Enforcement-point-with-the-type:** the bootstrap calls this one primitive (never a
second derivation); the equivalence is the KAT plus a one-site grep guard. The seed's window widens
by one derive, staying inside the same `&master_seed` borrow (no new lifetime; the actor never gets
the seed — `stake_engine.rs:2600` takes no seed).

### 5.3 SA-DQ-3 — phantom window + arm #3 fixture (co-designed, evidence already exists)

The window is `persist_bond_record` → the pscan's own **reorg-deep** `BondPostMatch` confirmation
(`accrual.rs:416`; released never on a daemon claim — `dispatch.rs:596-607`). Un-confirmed within
an exhaustively-scanned range = `ReconcileVerdict::AbsentWithinCovered` (`reconcile.rs:50`) = the
exact GC-eligible phantom SP-R0 arm #2/#3 consume. **The DQ-F fire fixture writes itself:** drive
first-stake to `persist_bond_record`, skip/crash the dispatch, advance the scan past `covered`,
assert arm #3 collects the phantom `bonded_slots[S]` — through the real production path, no
`for_test()` (SP-R0 DQ-F Guard 1). This is the *one* fixture both rounds share.

### 5.4 SA-DQ-4 — the input-count invariant (owned here) realized by `stake_in`'s shape — the funding half SUPERSEDED 2026-12-09: `stake` funds its persona with one output and `stake_in` is REJECTED (`SINGLE_STAKE_ENTRY.md` SV-Q1)

- **Ground truth:** the bond post **sweeps the entire eligible funding set** (`sweep_funding_outputs`,
  `bond_assembly.rs:363-384`, no subset), so the first bond's input count = the number of
  `PFundingOutputRecord`s P holds. To reveal **one** input, the funding must arrive as **one** output.
- **`stake_in` is the realization, and it is a *distinct* surface** (a **precisification** of the
  Round-0 "#332 *is* the stake_in site"). `stake_in` is a **principal-orchestrator wallet
  method** (**built 2026-07-18**, `f8a1254c2`; this line read "unbuilt" until 2026-09-11 —
  see the note under this bullet list) — `stake_in(amount) -> PendingTx`, an ordinary FCMP++ transfer principal→persona
  (`PRINCIPAL_STAKE_LIFECYCLE.md:108/336`), whose *design* funds each admission as **one structured
  `bond_floor + cover` output** (`ARCHIVAL_GF4B_BACKING_LINEAGE.md:388-391`); that `cover` output **is**
  the SP-7 cold-start cover ("one design across two surfaces", `PRINCIPAL_STAKE_LIFECYCLE.md:226-227`).
- **Ownership split (SA-R1-c):** this round owns the **invariant** — *the common-case first bond
  consumes exactly one funding input* (the checkable GF4b-2 criterion, `FOLLOWUPS:168-172`) — and the
  **enforcement** (a debug-assert / gate at assemble that the swept count is 1 in the common case,
  multi-tranche a **consciously-logged** exception, `GF4B:421-422`). The principal-side `stake_in`
  **funding-shape** (emit one structured output) is a co-gating method homed in
  `PRINCIPAL_STAKE_LIFECYCLE.md`; **both land pre-genesis** (`GF4B:406-414`) and cross-reference. The
  round does not defer the count — it enforces the invariant and points at `stake_in` for the shape.

> **Correction 2026-09-11 — `stake_in` was built on 2026-07-18 and this row said
> otherwise for 55 days.** The bullet above described it as an "unbuilt
> principal-orchestrator wallet method"; it was at line 153 of
> `rust/shekyl-engine-core/src/engine/principal_stake.rs` at `ad08c1157c`, with the
> facade at line 108 of `stake_facade.rs`, the wallet-RPC action at line 77 of
> `shekyl-wallet-rpc/src/staking_actions.rs`, CLI resolution in `resolve.rs`, and
> tests at each layer (all at that commit; `stake_in` was deleted 2026-12-10,
> `SINGLE_STAKE_ENTRY.md` SV-Q1). **SA-DQ-4's invariant is unaffected and its shape criterion is
> met:** the funding-shape half this row points at `stake_in` for is discharged in
> `ARCHIVAL_GF4B_BACKING_LINEAGE.md` §3.5, against
> `stake_in_request_is_a_single_output_to_the_active_persona`
> (line 276 of `principal_stake.rs` at `ad08c1157c`). Dated rather than applied silently: this row reads as a
> *plan* for work not yet begun, and a reader grounding on it would have set out to
> build a method already carrying tests.

### 5.5 SA-DQ-5 — GF-7 preserved by construction (hold-across-reopen already built)

Bond broadcast exists **only** in the running **bond** dispatch driver (`pscan/dispatch.rs:584`;
read as the bond path specifically — `claim_dispatch.rs:14` is a *separate* reward-claim broadcast,
not on the first-stake path); `SignBond` does not broadcast (`stake_engine.rs:1318`), and the
broadcast seam is private to `start_pscan` (`start.rs:595`). The GF-7 entry-gap **offset is drawn at sign** (`stake_engine.rs:806`) but
**realized** — due-block gating + dispersal jitter — only by the post-reopen scheduler
(`dispatch.rs:259-263,556`). So the fork resolves to **hold-across-reopen, broadcast through the
scheduler**, and the mechanism is **already built**: assemble persists to the durable
`.wallet.pending` seal (`bond_orchestrator.rs:283-289`), which survives reopen and is dispatched at
its offset. **Enforcement-point-with-the-type:** there is *no inline broadcast path to misuse* — a
pre-reopen/inline send is not expressible, so GF-7 is structurally preserved as long as first-stake
uses `AssembleBond`→pending-store (never a bespoke send).

### 5.6 Round-1 decisions to ratify

- **SA-R1-a — the spawn-gate relaxation (the one genuine code change).** `spawn_stake_engine_if_staker`
  gates on `staking_enabled` (`lifecycle.rs:894`). First-stake needs a spawned StakeEngine + handle to
  assemble against **before** persist flips the flag. **Proposed:** relax the gate to
  `staking_enabled || first_stake_intent(S)`, and derive `{S} ∪ lookahead` for the intent so the
  bootstrap spawn **is** the real spawn (no throwaway bootstrap actor). The intent is a transient
  parameter to `assemble()`, never persisted (persistence is `persist_bond_record`'s job). Confirm
  this over the alternative (a distinct short-lived bootstrap StakeEngine for `{S}`).
- **SA-R1-b — the typestate-forced order + sweep-before-persist.** The order is **not a free choice**:
  the persist-before-use typestate forces `persist_bond_record` (mint ticket) **before** sign/assemble
  (§5.0; sign has no ticket otherwise). The one degree of freedom is **sweeping before persist** —
  validate funding first, so an insufficient-funding first-stake fails closed with **no** durable
  staker state (§5.7 W1), rather than flipping `staking_enabled` and *then* finding the funding short.
  The unavoidable window this leaves (persist done, sign/assemble not) is §5.7's W2, handled by
  seed-gated resume.
- **SA-R1-c — the SA-DQ-4 ownership split** (§5.4): invariant + enforcement here; funding-shape in
  `stake_in`. Confirm both are pre-genesis and cross-referenced, and that a debug-assert-on-count at
  assemble is the right enforcement locus (vs. only shaping `stake_in`).
- **SA-R1-d — the credentialed-`stake`-RPC shape** (§5.1): first-stake takes the password and drives a
  first-stake-intent (re)open. Confirm this over a create-time-only first-stake (which would forbid
  staking an existing wallet — likely too restrictive).

### 5.7 Ratifications + pins (maintainer review, 2026-07-18) — SA-R1-b's sweep and its W1/W2/W3 table SUPERSEDED 2026-12-09 by `SINGLE_STAKE_ENTRY.md` SV-Q2's windows; SA-R1-a, -c and -d stand

**SA-R1-a — RATIFIED, with a pin.** Equivalence is stronger than §5.2 stated: `derive_archival_p_keys`
has *one* production caller (`lifecycle.rs:934`); the others are `#[cfg(test)]`. So the gate relaxation
routes first-stake through the **same call site** as reopen-derive — one path, not one-primitive-two-callers.
**Pin (firewall gate):** `first_stake_intent(S)` must be **transient** (never persisted; the gate decides
whether personas derive *at all*, so a sticky intent would derive personas for a non-staker). It is set
**only** by the credentialed `stake` RPC's open-with-intent parameter and is `false` in every other open;
an **aborted first-stake** (spawn without persist) leaves **only transient** derivation (dropped at
open-scope end), **no persistent persona** — the durable staker state is exactly what `persist_bond_record`
writes, nothing sooner.

**SA-R1-c — RATIFIED as framed.** `stake_in:108` is an ordinary FCMP++ transfer to P's stealth address
(touches no P secret; P is a public recipient), so the source-linkage break is the base membership proof —
correctly deferred. "Common-case one-input" is the right characterization, not an under-sell: GF4b-2 is
**self-privacy**, so a **wallet-local default** is the correct discharge (consensus cannot force one-input
without breaking legitimate multi-input bonds), and the first bond is the strongest slice because it is
one-input **by construction** of the clean path (P holds exactly the one `stake_in` output at first-stake).

**SA-R1-d — RATIFIED, with two pins.** (1) the re-materialized seed stays **transient** — dropped at the
reopen function's end, never handed to the actor (SA-DQ-2's own rule); (2) the `stake` RPC is
**local-transport + `Capability::Full`** (`types.rs:211`), so the password crosses only a local boundary.

**SA-R1-b — RATIFIED the ordering; the crash taxonomy is the one real gap (resolved below, in-doc, not a
Round 2).** The typestate forces **sweep → `persist_bond_record` → sign → assemble-persist(`.wallet.pending`)
→ dispatch** (sign needs the persist-produced ticket; the pending seal is written *after* assemble/sign —
`bond_orchestrator.rs:283`, over `assembled.bound_tx`). That is **three** crash windows, only the last cleanly
held-across-reopen. "Crash-after-persist yields the SA-DQ-3 phantom" is a *sub-case of the middle window*; the
three, against the typestate order, with recovery each:

| # | Window | Persisted state at crash | Recovery |
|---|--------|--------------------------|----------|
| **W1** | after sweep, before `persist_bond_record` | **none** — the sweep is in-memory; `.wallet.pending` is written only post-sign, so there is **no orphaned pending entry** (this corrects the Round-0 "unsigned sweep in `.wallet.pending`" framing); `funding_outputs` intact; `staking_enabled` **false** → non-staker | **retry.** The idempotency read (§5.1) sees `staking_enabled=false` and allows a fresh first-stake; the earlier sweep left nothing to reconcile. Clean. |
| **W2** | after `persist_bond_record`, before sign/assemble-persist | `staking_enabled=true` + `bonded_slots[S]` durable; **no** pending post (assemble never completed); the in-memory ticket is lost | **resume-first-stake, arm-#3-independent.** On reopen the wallet is a staker (persona `S` derives); the reopen path detects `bonded_slots[S]` with no pending/confirmed post for `S` and **re-mints the ticket** — `persist_bond_record` is **re-entrant** (slot-set push is idempotent, `stake_persist.rs:117-119/149-151`, and it returns a fresh ticket for the slot regardless) — then re-signs (a fresh GF-7 offset draw is fine) and re-assembles. This does **not** depend on arm #3 (which lands after activation per the DQ-F split); arm #3 is the **backstop** only for a truly-abandoned slot (user never resumes). |
| **W3** | after sign/assemble-persist, before dispatch | signed post durable in `.wallet.pending`; `staking_enabled`+`bonded_slots[S]` | **held-across-reopen (existing).** `start_pscan` reloads the seal and the bond dispatch driver sends it at its GF-7 offset. Clean. |

The **load-bearing recovery decision** is W2: **re-entrant `persist_bond_record` + resume-first-stake on
reopen**, *not* "arm #3 GCs and the user re-stakes" — because arm #3 is not live at first-stake's genesis
window, and a resume keeps a crashed first-stake progressing without a live GC. (SA-R1-b's sweep-before-persist
ordering from §5.6 keeps W1 clean; the persist-before-use typestate — persist mints the ticket sign consumes —
is what makes W2 exist at all, with W3 the success outcome.)

**W2 resume is seed-gated (the genesis-window behavior, stated not inferred).** Re-signing needs the spend
key → the **seed**, so resume is a **credentialed path**: it fires on a `stake` **re-invoke** (seed present,
`first_stake_intent` set), **not** on a plain reopen. A credentialed reopen that does *not* re-invoke `stake`
therefore does not auto-complete a W2 crash — the advisory `bonded_slots[S]` persists until a `stake`
re-invoke or (post-genesis) arm #3. This is **benign by the `StakingBlock` design**, not a new hazard:
`bonded_slots` is a *derive-time hint, not truth* (`staking_block.rs:47-63`), and a "`bonded_slots` entry
with no corresponding bond" is exactly the case it anticipates (`:51-54`); no aggregator treats it as
authoritative (`:62`). The only effects are local — persona `S` re-derived/scanned each open "for nothing"
(`:53-54`) and slot `S` burned from the monotone cursor (`:75`, preserving the no-reuse invariant) — never
an external observable. (An **open-time auto-resume** — the seed is live in every `assemble()` — is the
alternative if that window is later judged worth closing before arm #3; deferred here to avoid a surprise
on-chain broadcast on a plain open.)

**Two flags folded:** (1) §5.2's KAT citation corrected — the **fixed-vector** KAT
(`kat_archival_p_derive_v1_vectors`, corpus-hash-pinned, CI-run) already exists, so the genesis
freeze-the-frozen-primitive obligation is **met**, not outstanding. (2) §5.5's "DispatchDriver" read as the
**bond** dispatch driver specifically (`claim_dispatch.rs:14` is a separate reward-claim broadcast); the
no-inline-broadcast-from-first-stake property that GF-7 rests on is unaffected.

### 5.8 BUILD RECORD — first implementation (2026-07-18, `feat/stake-activation-entry`) — its preflight sweep, `-29500`/`-29502` and `stake_in` funding SUPERSEDED 2026-12-09 (`SINGLE_STAKE_ENTRY.md` SV-Q1/SV-Q2)

Landed exactly as ratified, plus one composition fact §5.0 left implicit:

- **SA-R1-a:** `Engine::open_full_with_first_stake_intent` → `assemble` →
  `spawn_stake_engine_if_staker(…, first_stake_intent)`; the gate is
  `staking_enabled || intent`, the intent slot rides the derive set and is tagged
  bonded-ELECT (actor-local — scannability + rotation-wipe-proofing; durable bondedness
  remains solely `persist_bond_record`'s write). The intent is a call parameter on this one
  entry; every other open passes `None`. Pin executable:
  `first_stake_intent_spawns_transiently_and_aborts_clean` (an aborted intent leaves
  nothing durable).
- **Composition fact (implicit in §5.0, forced by the substrate):** the preflight sweep
  reads the **sealed pscan state**, so the `stake_in` funding must be scan-discovered
  before it validates — the entry therefore starts the **on-demand** P-scan under intent
  (`Engine::start_pscan`; `start_pscan_if_staker` would park `None` pre-persist). A
  fresh `stake` call before the scan catches up refuses `-29500` (W1-clean) and the
  user retries; the scan keeps running.
- **The continuation** (`Engine::first_stake`, `bond_orchestrator.rs`): idempotency/W2
  split (pending post → `-29501`; confirmed post via the new
  `persona_canonical_id` projection against pscan `bond_post_matches` → `-29502`;
  durable-but-postless slot → resume) → preflight sweep with the production witness
  (W1) → re-entrant `persist_bond_record` → `mint_handle` → `assemble_bond_post` →
  `.wallet.pending` seal. No broadcast anywhere on the path (SA-DQ-5 structural).
- **SA-R1-c:** the count gate landed in `assemble_bond_post` post-sweep —
  `tracing::warn!` on `swept_inputs > 1` (consciously-logged, never a refusal). The
  principal-side `stake_in` funding-shape remains homed in
  `PRINCIPAL_STAKE_LIFECYCLE.md` (co-gating, pre-genesis).
- **SA-R1-d:** wallet-rpc `stake { password }` — `Capability::Full`-gated
  (`-29005` otherwise), password consumed into `Zeroizing` and crossing only the local
  transport; drives the close→reopen-with-intent Tenant dance; refusal taxonomy
  `-29500 StakeNotReady` (W1-clean) / `-29501 StakeInFlight` (W3) / `-29502
  AlreadyStaked` / `-29503 StakeRecordMoved` (PR-SA-5: the slot is read from the
  open engine BEFORE the credentialed reopen, whose SP-R0 reconcile may GC that
  slot as a phantom (arm #3) or burn the cursor past it for a retired persona
  (arm #2) — `first_stake` then refuses `WrongSlot` fail-closed. An arm #4
  adoption lands on `-29502` instead, correctly: the already-staked scan sees
  the adopted slot's bond post first. Nothing durable is written
  and a re-invoke reads the reconciled record, so it is a domain refusal, never
  the `-32603` internal fault it was first mapped to; no slot index rides the
  payload, rule 81), mid-flow failures name the W2 resume in their message
  (rule 82).
- **Retired:** the GF4b rule-21 dead-code half **(b)** on all five witness consumers
  (and the arm-#1 witness constructor's own allow) — the entry chain is their
  production caller; the compiler re-adjudicated every site.

**Still open after this landing (Guard-2 language):** SP-R0 arm #1 remains
**logic-discharged**; its **production-discharge** needs the DQ-F lane driven through
THIS entry (staking a wallet via the production `stake` path and asserting the GC
fire). **Named blocker, discovered at implementation:** the loop's confirmation half
is gated on the **PR-4b daemon submit-legs battery** — the regtest bond post today
terminates at the pinned Phase-C unimplemented-arm refusal, so no bond can confirm
on-chain for the scan to observe. The regtest tripwire's promotion note now names the
production-discharge leg explicitly (convert the harness to `Engine::first_stake`
and assert the sealed-state prune when PR-4b lands). Arm #3 landed in this same PR
(open-time phantom GC, logic-discharged by the co-designed SA-DQ-3 crash fixture;
its production-discharge rides the same PR-4b-gated lane). The
`stake_in` principal-side funding shape and the reopen-friction polish
(`FOLLOWUPS` V3.x) stay with their own homes.

**UPDATE 2026-07-18 — arm #1 PRODUCTION-DISCHARGED (PR-4b).** The blocker landed
(the bond-post Phase-C battery) and the regtest tripwire is promoted exactly as
named above: `e2e_staker_bond_post_reaches_the_daemon_submit_gap` now enters
through `Engine::first_stake` (preflight sweep → durable persist → assemble →
pending seal — the `arm1_watch_pruning_live` witness minted inside the entry,
no `for_test` deviation on the path), re-lifts the sealed post
(`PBoundBytes::from_pending`) through the audited posture→submitter choke
point, and asserts accepted → mined → bond-post match + `BondPostChange`
change funding re-discovered with the **swept funding records PRUNED from the
sealed state** — the DQ-F production fire, live. Arm #3's production-discharge
form (a crashed real `stake` flow collected at the next production open) is
now **unblocked** but not driven by this harness; it remains open with its
fire-lane test (`sp_r0_arm3_fire.rs`) as the logic evidence.

### 5.9 POST-REVIEW HARDENING (2026-07-18, same branch — high-effort review findings, all fixed)

A full review of the first implementation surfaced ten defects; every one is fixed on
this branch (fix-all-pre-genesis discipline). The load-bearing changes, each with a
regression test:

- **Wallet-level idempotency + slot guards (`Engine::first_stake`).** The SA-DQ-1
  refusal was per-slot (only the passed slot's persona was checked), so a call naming
  any other slot minted a durable second first-stake. Now: pending-post check is
  wallet-level (`-29501` on ANY sealed post); `AlreadyStaked` sweeps **every** recorded
  bonded persona; and a new typed `WrongSlot` refusal pins the actionable slot — a
  resume acts only on a recorded bonded slot, a fresh stake only on the monotone
  cursor (the no-reuse invariant, enforced at the `pub` boundary so no embedder slot
  value can mint or re-activate).
- **Verify-then-close (`stake` RPC).** The intent reopen closed the wallet before the
  password was ever checked — a mistyped password logged the user out. Now the
  password is verified against a snapshot of the sealed envelope taken from the
  open handle (`WalletFile::sealed_keys_envelope`: the keys bytes that handle read
  under its lock, because on Windows the lock is mandatory and a second handle
  cannot read the file; verified after the engine lock is released so the KDF
  blocks nothing) and the daemon connected **before** the close; post-close reopen
  faults attempt a best-effort plain restore reopen. The close is also name-bound
  (`take_and_close_tenant(expected_name)`), and the continuation runs on the exact
  engine arc inspected/installed — no tenant re-acquire a concurrent open could swap.
- **Dark-scan self-heal (`stake` RPC).** A failed `start_pscan` after the intent
  reopen left the actor resident with no scan; every retry took the continue path and
  spun on `-29500` forever. `needs_intent_open` now also fires when no P-scan handle
  is parked, so a retry reopens and re-arms the scan.
- **Refusal taxonomy split (rule 82).** Internal reads (pending/pscan seal, persona
  id) and the daemon fee estimate were all mapped to the `-29500` "fund and retry"
  refusal. New `FirstStakeError::State` (internal, W1-clean) and `::FeeEstimate`
  (→ `-29102`) keep the funding refusal for genuine fund/sync states only.
- **Amount-free error surface, both paths.** The post-persist assemble/sign path
  rendered `InsufficientFunding {available, required}` (and `OutputNotYetDrained
  {gindex}`) verbatim. `funding_refusal_detail` is now the single sanitizer (gindex
  arm included) and `engine_failure_detail` routes the nested assembly arms through
  it; the amount-free KAT covers all three surfaces.
- **One sweep body.** The W1 preflight was a hand copy of the assemble sweep and had
  already drifted (it omitted the `BondFloorZero` refusal — a zero-floor first-stake
  would have persisted, then failed as a W2 phantom). Both now call the single
  `sweep_bond_funding`.
- **Arm-#3 GC degrades on a corrupt seal.** A truncated/undecodable pscan or pending
  seal made `Engine::open_full` hard-fail for any staker — an auxiliary, re-derivable
  cache bricking wallet open. The GC now skips (keep every slot, `warn!`) on seal
  read/decode failure; the scan path still fails loud on the same seal.
- **GF-7 release-ordering contract (pinned, not yet exercisable).** The GC's
  wrongful-drop safety rests on the pending record being durably released only
  at-or-after the match-bearing pscan seal is durable. Nothing releases a pending
  post today; the contract is now binding doc on `reconcile_phantom_bonded_slots`
  and `PendingPostState`, and the GF-7 dispatch PR must land a crash-ordering test
  against that window before any release path ships.
- **Zeroizing password on every path.** `stake`'s password is consumed into
  `Zeroizing` immediately after parse (the continue path and every early error
  previously dropped a plain `String`).
- **Spec caught up.** `docs/api/wallet_rpc.yaml` now specifies `stake` (params,
  result, `-29500..-29502`; extended to `-29503` by PR-SA-5) — the code's
  error-code enum claims the yaml as its source of truth, and the method had
  landed without it.
