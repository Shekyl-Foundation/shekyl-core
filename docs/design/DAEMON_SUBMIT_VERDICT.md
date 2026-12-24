# Daemon Submit Verdict — Rust cutover of the transaction-submit path

**Status:** LIVING CONTRACT. §3 and §4 last verified 2026-11-28 against
the pool's owner (#1581); their `path:line` citations are read at
`71f5eea234`. The offer, the wait and the turns (§3.1, §4.1) were
rewritten 2026-12-19 and name functions instead. The
wire contract (§2), the liveness hand-off (§5) and the threat model (§7) are the converged result of six adversarial design rounds
and the 2c round (F40, F41); the rounds' decisions (D1–D5) and findings
(F1–F41) are recorded in §1. §3 and §4 state the admission engine as built:
the engine parses, sends one offer through the caller's door, and names the
verdict; the pool's owner and its door judge (rulings in
[`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) RV-6, RV-7, §5a and §5b). §8's
dispositions and §12's PR table are the record the contract froze on.
**Process rule:** [`126-sub-pr-design-discipline.mdc`](../../.cursor/rules/126-sub-pr-design-discipline.mdc)
(consensus-adjacent: the submit path is judged by the same door as every
other offer to the pool, and an entry admitted without its proofs is a
consensus-integrity break, not a refactor).
**Spec-first per** [`05-system-thinking.mdc`](../../.cursor/rules/05-system-thinking.mdc):
this document freezes the contract and the parity matrix (§8) **before** any
implementation PR lands; the wire format falls out of this spec.
**Timeframes (rule 05):** *now* — the wallet rewrite needs a truthful submit
contract; *mining-era end* — the contract is fee-market-neutral and carries no
reward-era assumptions; *V4 lattice-only* — the verdict enum is
crypto-agnostic (causes name chain facts, not proof systems; `StaleRoot`
survives any membership-proof successor).

---

## 0. Problem statement (verified at source, not from docs)

The RPC transaction-submit path is a Monero-inherited compensation stack. At
the moment `on_send_raw_tx` executes, the daemon holds every fact a wallet
needs — identity-in-pool, identity-in-chain, whose key image conflicts, the
true rejection cause including stale FCMP++ root — and then (a) evaluates them
across several non-atomic lock scopes, so the answers can be mutually
inconsistent within one call, and (b) projects them into a reply schema (a
status string plus independent booleans) that cannot express them even when
they are consistent. Everything downstream is client-side reconstruction of
information the daemon had in hand and destroyed.

Defects, each verified against source:

| # | Defect | Site |
| --- | --- | --- |
| 0.1 | Identity hits return `true` with untouched `tvc`; `tvc.m_relay` default-initializes to `none`, so the RPC collapses **already-in-pool** and **already-mined** into `OK + not_relayed` | `cryptonote_core.cpp:1075-1085`, `core_rpc_server.cpp:1199-1206` |
| 0.2 | A txid in `m_timed_out_transactions` is rejected on resubmit with `m_verifivation_failed = true` and **no cause flag** → generic `Failed` → wallet maps a terminal rejection and releases locks on a tx that provably diffused before aging out. Stable false-terminal in the dangerous direction | `tx_pool.cpp:161-167` |
| 0.3 | `m_timed_out_transactions` grows without bound: inserted at `:764`, no erase path anywhere | `tx_pool.h:677`, `tx_pool.cpp:764` |
| 0.4 | Identity check, pool key-image check, and `check_tx_inputs` sit in separate critical sections; a relay-state upgrade or block-add landing between them turns a self-duplicate into `tvc.m_double_spend` on the wallet's own tx | `cryptonote_core.cpp:1075`, `tx_pool.cpp:218`, `:237` |
| 0.5 | FCMP++ verification of RPC submits runs under the pool lock (with the blockchain lock taken inside `check_tx_inputs`), head-of-line-blocking block ingestion for the duration of an expensive proof verification | `tx_pool.cpp:237` → `blockchain.cpp:3838-3850` |
| 0.6 | Stale FCMP++ root is detected, logged, and discarded — the wallet cannot distinguish "root moved, rebuild proof" from "malformed, never retry" | `blockchain.cpp:3736-3765`, `docs/FOLLOWUPS.md` `fcmp_root_stale` |
| 0.7 | `add_tx` calls `prune(m_txpool_max_weight)` *after* recording success; the just-inserted tx can be evicted while the caller reports success | `tx_pool.cpp:376`, `prune()` at `:418` |
| 0.8 | **Pre-existing defect (F22 leg 1):** `remove_stuck_transactions` evicts on receive-time age only; nothing evicts a tx whose FCMP++ reference crossed the max-age window → unminable, network-dead txs strand in the pool (and answer `AlreadyInPool`) for up to 3 days | `tx_pool.cpp:751-803` |
| 0.9 | **Pre-existing defect (F22 leg 2, live miner footgun):** `is_transaction_ready_to_go` honors the `fcmp_verified` cache seed; the verification hash binds proof‖referenceBlock‖key-images but **not height**, so template construction never re-runs ref-age and can pull a stale-ref tx into a block template **other validating nodes reject** (block validation runs ref-age before the FCMP skip) | `tx_pool.cpp:1477-1490`, `blockchain.cpp:4115-4147`, `:3745-3765` vs `:3830` |
| 0.10 | Wallet-side compensation fictions accumulated against all of the above: the `AlreadyKnown` outcome, the never-constructed `ProofStale`, `FeeTooLow`'s accidental safety, the three-bucket relay partition | `shekyl-rpc-client/src/lib.rs:191-`, `transaction_submitter.rs:36-` |

The conflict is not a wallet classification problem and not a missing-RPC
problem. It is that the daemon destroys facts it holds. Shekyl owns the
daemon, is pre-genesis, and this is wallet↔daemon wire, not consensus: there
is no compatibility constraint forcing inheritance of the lossy schema.

**The fix at one sentence:** the daemon computes a single truthful
`SubmitVerdict`: Rust parses the submission, the pool's door judges it, and
the engine names the verdict from the door's answer — and the wallet's
cleverness reduces to a projection verifiable by inspection.

---

## 1. Decision record

Six review rounds. Architecture converged and closed at round 5; round 6
hardened invariants and the freeze gate without reopening structure. Entries
here are binding; the referenced sections carry the mechanics.

**Round-2 decisions (user-ratified):**

| ID | Decision |
| --- | --- |
| D1/D2 | **Rust cutover, not C++ patching.** Validation and verdict logic move to Rust; the question was never "wrap the C++" but "is Rust equivalent (→ §8 parity matrix) and is cutover feasible (→ §3/§4)". C++ is reduced to logic-free state shims. |
| D3 | **`PreviouslyEvicted` deleted.** With FCMP++ reference-age mechanics (5..100-block window, `cryptonote_config.h`), aged-out resubmits resolve naturally: `AlreadyInChain`, `DoubleSpendConflict`, `StaleRoot`, or — for a still-fresh-ref unmined tx — full re-verification and `Accepted`. No eviction-history set, no relay bit, no `None` ambiguity arm. |
| D4 | **`diffused` payload deleted; three-bucket partition retired.** Chain-confirmation observation replaces daemon relay claims as the wallet's liveness key (trustless where the bit was trusted metadata). Reopen clause in §11. |
| D5 | **Minimal verdict enum**, transport failure stays in the `Err` arm of `Result`. |

**Findings index (all folded in):**

| Round | Findings | Landed in |
| --- | --- | --- |
| 1 | F1–F12: lock-order pin, FCMP++ cost, diffused-predicate ambiguity, version skew, txid canonicalization, race testing, oracle honesty, retry policy, spent-on-submit, dual-parser honesty, FFI-vs-wire contract distinction, evicted-history bounds | §2.3, §3, §4, §7.3, §10, §11 |
| 2 | D1–D5 above; F13–F19: F13 → F21 (reorg re-check); **F14 held open through round 5 — resolved round 6** (awaiting-confirmation durability, §2.6); F15 → Phase B takes both locks in one scope; F16 → trust rider (§7.2, via D4); F17 → moot under D3; F18 → Phase-C lock-freedom by construction (§3.1); F19 → skew test C | throughout; §2.6 |
| 3 | F20 (liveness machinery), F21 (reorg re-check), F22 (two pre-existing defects), F23 (prune-after-accept), F24 (txid authority), F25 (attestation choke point), F26 (FFI struct tests), F27 (no `detail` on wire), F28 (`Malformed` loop-breaker), F29 (`tx_sanity_check` parity rows) | §5, §3.1, §6, §3.4, §3.5, §4, §2.2, §2.5, §8 |
| 4 | Liveness ownership hand-off; embargo-as-kernel; health context; privacy-tiered escape ladder; `diffused` staking reopen | §5, §11 |
| 5 | F30 (rebuild-wound mechanization — **gating**, folded from first draft), F31 (resubmit is a status query), F32 (health-metadata trust rider), F33 (certificate witness type + blob binding); minors a–d (commit-check-time wording, matrix-pending hypothesis, F22 leg interaction, O(1) template re-check) | §7.1, §5.3, §7.2, §3.5, §3.1, §8, §6 |
| 6 | F14 resolution (awaiting-confirmation persistence + confirmed-absent release), F34 (Phase-D dynamic-policy re-gate), F35 (noise-zone black-hole threat entry), F36 (archival-arm matrix rows, pinned at source), F37 (`FeeTooLow` loop-breaker + fee-param rider rows), F38 (schema-evolution authoring rule), F39 (Phase-C concurrency bound); minors a–d (Phase-D most-terminal-first order, watchdog present/absent branch, second-entry-point sweep, lock-freedom-by-construction sentence) | §2.6, §3.1, §4.4, §7.5, §8.7.1, §2.5, §7.2, §2.3, §11, §5.3, §9 |
| 2c (2026-07-04, post-convergence) | F40 (`AlreadyInChain { height }` — §2.2 reasoned carve-out with R1 rescan-never-release + R2 fruitless-rescan breaker), F41 (constant-work-on-Conceal invariant + transport-layer per-source rate-limit sibling + cache reversion clause; structural round same day: three-layer enforcement decomposition — `MustFullyVerify`/`FastPathEligible` disclosure-capability tokens seal the engine-cache vector at compile time, transport no-memoization becomes a named-and-tested assumption, the invocation-count tripwire guards only the irreducible battery-timing residual) | §2.1, §2.2, §2.3, §2.5, §3.1, §3.2, §7.2, §10, §11 |

The round-2 row's F13–F19 mapping was itself a round-6 fix: the index
previously jumped from round 1 to round 3, and F14 — the one round-2 finding
that was *not* absorbed elsewhere — fell through exactly the between-rounds
seam this record exists to prevent. The mapping is now explicit so absorption
is auditable, not assumed.

---

## 2. The wire contract

Owned by the new `rust/shekyl-rpc-types` crate — the single Rust definition
consumed by `shekyl-daemon-rpc` (server) and `shekyl-rpc-client` (wallet).
The C++ `tx_verification_context` becomes an internal detail behind it (and
remains the P2P ingestion contract, untouched — §9.4). The contract **freezes
when the parity matrix (§8) clears**; until then it is a draft.

### 2.1 Types

```rust
/// The daemon's atomic verdict on one submitted transaction.
#[derive(Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum SubmitVerdict {
    /// Admitted to this daemon's pool at commit-check time; relay is
    /// daemon-owned from here (§5.2).
    Accepted,
    /// Identity match: these exact bytes (same txid) are in the pool.
    /// `relay` is required: `held`, `held_overdue`, `published`, or
    /// `untracked`. The daemon judges `held_overdue` when the state is
    /// read, on its own clock. A missing origin row is `untracked`.
    AlreadyInPool { relay: PoolRelay },
    /// Identity match: this txid is in the main chain, confirmed at
    /// `height`. The height is the lock-lifecycle discriminant (§2.5): it
    /// decides *which release path* clears the awaiting-confirmation lock
    /// — refresh catch-up (confirming block above the wallet's synced
    /// height) vs targeted re-scan (at/below it). Carve-out from §2.2 wire
    /// minimalism, reasoned in §7.2 (F40): unlike the deleted relay-`height`,
    /// this is not trusted-daemon metadata the wallet consumes as truth —
    /// it is a routing hint whose misuse is damage-capped in both
    /// directions.
    AlreadyInChain { height: u64 },
    /// Not in pool, not in chain, and not admitted — `cause` says why.
    Rejected { cause: RejectCause },
    /// Delivered, verdict pending (Rick, 2026-12-20): the daemon is behind
    /// the chain, or no proof worker is free for it. The pool holds the
    /// bytes and judges them in their turn; the call never waits for that
    /// turn. Offering the same bytes again answers `Queued` until then, and
    /// the verdict after (one pending offer per txid, §4.2).
    Queued,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectCause {
    /// Parse, structural, semantic, or policy-static failure — including
    /// coinbase-submit, zero-fee, tx-extra cap, nonzero unlock time,
    /// key-image domain/order violations. Deterministically permanent for
    /// these bytes.
    Malformed,
    /// Fee below the floor: the relay floor (CEN-M3) when the pool's owner
    /// takes the offer or when it admits it (the floor is per-block dynamic,
    /// §3.1 / F34), or no room in the pool at this rate (CEN-M10). All mean
    /// the same thing to the wallet: not in the pool, fee is why.
    FeeTooLow,
    /// A *different* transaction (pool or chain) consumes at least one of
    /// this tx's inputs — a key image, or an archival claim slot (a bond
    /// record already posted for this P; a serve-credit already claimed for
    /// this (P, shard, epoch); §8.7.1). Named from the door's refusal and
    /// the facts at the second reading — never from the first reading
    /// alone (§3.1), so it genuinely means a competing consumption.
    DoubleSpendConflict,
    /// The FCMP++ reference block is no longer canonical (reorged away), or
    /// the curve-tree root at the reference height no longer matches, or the
    /// tree depth moved out of range. Rebuild the proof against a fresh
    /// root; input selection is still sound.
    StaleRoot,
    /// Reference block is canonical but younger than
    /// FCMP_REFERENCE_BLOCK_MIN_AGE. Timed backoff, then resubmit-same-bytes.
    ReferenceTooRecent,
    /// Reference block hash unknown to this daemon (typically: daemon not
    /// yet synced to it). Sync-gated retry (§2.5).
    ReferenceNotFound,
    /// A consensus row refused the transaction against this chain when the
    /// pool committed it (3.63; the flip). Terminal: the bytes are sound and
    /// the chain decides. The row rides as `Rejected`'s `row` ("CEN-J15").
    ConsensusRule,
    /// Forward-compat catch-all: a cause this client build does not know.
    /// A pre-flip daemon's `join_market_unsupported` (left the set at
    /// 3.63) reads as this.
    #[serde(other)]
    Unrecognized,
}
```

The client-side type is `Result<SubmitVerdict, RpcError>`:

- **A verdict is truth at commit-check time** — act on it (lock lifecycle
  transitions only; ledger `spent` finality stays refresh-authoritative).
- **`Err(RpcError)` is the only irreducible ambiguity** (Two Generals:
  transport drop after send). Handled by TTL-then-resubmit; any subsequent
  definite verdict resolves it.
- **`Queued` is a delivery, not a judgement**: the bytes reached the pool,
  and the verdict is collected by offering them again (§2.5).

The three-bucket relay partition (definitely-relayed / definitely-not /
ambiguous) is **retired as a designed artifact**. What remains of it is the
trivial reading above: verdicts are definite; transport errors are not.

### 2.2 Wire minimalism

- **No payloads.** No `relayed`, no `diffused`, no relay-state `height`, no
  `was_diffused` (D3/D4). Every deleted field was either trusted-daemon
  metadata the wallet must not consume (§7) or a snapshot the wallet can
  observe trustlessly via refresh.

  **One reasoned carve-out (F40, 2c design round 2026-07-04):**
  `AlreadyInChain { height }`. The deleted relay-`height` failed both tests —
  relay metadata the wallet would have consumed as truth, *and* observable
  via refresh. The confirming-block height fails the second test in exactly
  the case that matters: when the confirming block is at/below the wallet's
  synced height with no reorg re-scan pending, refresh **never re-observes
  the spend** (the FOLLOWUPS stranded-lock finding), so "observe it
  trustlessly via refresh" is false there by construction. And it passes the
  first test because the wallet does not consume it as truth — it consumes
  it as a **release-path discriminant** (§2.5), with misuse damage-capped in
  both directions (§7.2 rider row). A unit `AlreadyInChain` forces the
  wallet to *guess* which release path applies; the guess is steerable by
  anyone who can slow the wallet's own daemon's block delivery, converting
  the guess into a selectable-input leak plus F28/F37 alarm fatigue on
  demand. Decidability beats minimalism here; the minimalism rule survives
  for every field that remains deleted.

  The carve-out is admitted **through the §5 principle** ("daemon messages
  *inform* wallet refresh decisions; they never *drive* them"), which is the
  test the deleted fields failed and this one passes — provided two rules
  are pinned as part of F40 itself:

  - **F40-R1 (rescan, never release).** A `height ≤ synced` claim authorizes
    a *targeted re-scan* and nothing else. Lock release comes **only** from
    refresh observing the spend (`mark_spent`,
    `ledger_indexes.rs`) or the §2.6 confirmed-absent watchdog path — both
    cross-check chain data the daemon cannot forge (§5.1). A failed re-scan
    must not release; it falls through to the F31 status query. Under R1 the
    height *informs* (which disposition to attempt) and never *drives* (the
    irreversible action is always refresh-authoritative) — the exact line
    §5 draws.
  - **F40-R2 (fruitless-rescan breaker).** Without a bound, a lie-low daemon
    gets a free wallet-work amplifier: each false `height ≤ synced` claim is
    cheap for the daemon and costs the wallet a re-scan. Consecutive
    daemon-directed re-scans that find no matching tx count against an
    F28/F37-family loop-breaker — N fruitless re-scans trip an operator
    alarm ("your daemon is claiming confirmations that don't exist"), the
    honest §7.1 surface for a violated trust bound. The lie is
    self-limiting and surfaces as the alarm it should be.

  Asserting the field without R1/R2 would contradict §2.1 (verdict-driven
  irreversible action) rather than satisfy §5; the two rules are what make
  the carve-out a carve-out and not an erosion of the rule.

  *Disambiguation (same field, opposite directions):* F40 is the **wallet**
  consuming a height as a bounded release-path discriminant — permitted
  under R1/R2. It is unrelated to, and must not be conflated with, F22
  leg 2 (§1 defect 0.9, fixed in PR-3): the **daemon's template
  construction** trusting a cached verification result whose hash does not
  bind height — the live consensus footgun. A later reader seeing "height"
  near "cache" in this document is looking at two different hazards with
  two different fixes.
- **No `detail` field (F27).** Sub-cause diagnostics (which of the ~12
  `Malformed` legs fired) are logged daemon-side at `INFO`, keyed by txid,
  where they are trustworthy and operator-correlatable. A wire field the
  wallet never branches on is erosion bait — the next maintainer starts
  branching on it — and a remote-daemon metadata channel.
- **Bootstrap-daemon forwarding does not exist on the new route.** Forwarding
  a submit to an arbitrary third-party daemon (`core_rpc_server.cpp:1120-1123`)
  is a silent trust-bound violation (§7.1): the wallet believes it spoke to
  its own daemon. A not-ready daemon returns a transport-level busy error;
  the wallet's health context (§5.2) distinguishes syncing from stuck.

### 2.3 Version-skew rules (F4)

Wallet and daemon are released together but not deployed atomically:

- Unknown `cause` string → deserializes to `Unrecognized` (`#[serde(other)]`)
  → disposition per §2.5 (release + one-shot rebuild). Fail-safe direction:
  never treat unknown-cause as retryable-in-place, never as
  ambiguous.
- Unknown `verdict` tag → deserialization error → the `Err` arm (transport-
  equivalent ambiguity, TTL-resubmit). A verdict the client cannot name is
  not a verdict it can act on.
- Wire types tolerate unknown *fields* within known variants — **no
  `deny_unknown_fields`** — so additive daemon-side evolution does not break
  older wallets.
- All three behaviors are pinned by the skew tests in `shekyl-rpc-types`
  (§10).

**Schema-evolution rule (authoring constraint, F38 — binding).** The runtime
asymmetry above is safe only while authors stay on the right side of it:

- New **rejection** semantics MUST land as additive `RejectCause` variants.
  Older wallets then degrade to `Unrecognized` → release + one-shot rebuild —
  the fail-safe direction, with the F28 loop-breaker bounding the worst case.
- New **top-level `SubmitVerdict` tags** are reserved for genuinely new
  *non-rejection* dispositions and are a **breaking change** requiring a
  coordinated wire-version bump plus skew-test extension. A rejection-shaped
  top-level tag would route every older wallet into `Err` → TTL-resubmit →
  the same unknown tag: a designed-in routine loop on every such release
  (the watchdog alarm would fire, but as a recurring operational cost, not a
  safety net).
- New **required fields on existing variants** (the third category, named by
  the F40 `AlreadyInChain { height }` addition) are asymmetric: an older
  wallet tolerates the new field (no `deny_unknown_fields`), but a newer
  wallet reading an older daemon's field-less variant takes a
  deserialization error → the `Err` arm → TTL-resubmit → the same error — a
  loop with the same shape as the rejection-shaped-tag hazard. **Pre-genesis
  this is a non-event** (wallet and daemon are released together, there are
  no deployed users — the atomic-cutover inversion per
  `16-architectural-inheritance.mdc`), and F40 lands that way: required
  field, frozen JSON fixtures updated, no `Option`. **Post-genesis**, a
  field addition to an existing variant MUST be optional-with-default
  (`#[serde(default)]`-shaped) or it is a breaking change under the same
  coordinated-bump rule as a new tag.

This is the priority-3 surface: the rule that makes the skew guarantee
durable rather than incidental. Reversion clause in §11.

### 2.4 Endpoint

`POST /submit_transaction`, body `{ "tx_blob": "<hex>" }`, response is the
serde-tagged verdict (HTTP 200 for every verdict including `Rejected`;
transport/availability failures use transport-level status codes). Served
natively by the axum server in `shekyl-daemon-rpc`; never proxied to the C++
HTTP stack. The legacy `/send_raw_transaction` + `/sendrawtransaction` routes
dual-serve within the PR series only and are deleted in PR-5 (§9).

**The call is held only while its offer is being judged** (Rick,
2026-12-20). The pool judges an offer at once when the node is current and
a proof worker is free for it; otherwise it queues the offer and the call
answers `queued` at once (§4.2). A session is never spent waiting for
capacity, so a wallet's sends cannot take every session it holds to a node
while that node catches up on a block or its workers are busy.

**A queued offer belongs to the client key, not to the session** (Rick,
2026-12-21). It waits on after the session that made it closes, and ends
only at its verdict, when its reference block ages out (`Rejected{StaleRoot}`
to the next offer of the bytes), when the operator removes the key
(`rpc_client_remove`), or when the node stops. The bound on queued offers
is the key's too, over every session and reconnect: a caller whose queued
offers already hold its source's bound (one message's worth, §4.4) is
refused at once with `bound.queued`, class `OverResourceBound`: no verdict,
and the client offers the bytes again later. The host's connections share
the operator's one bound. A peer's transactions are unchanged: they wait at
the pool as before.

Request-surface trims relative to `COMMAND_RPC_SEND_RAW_TX`:

- **`do_sanity_checks` deleted.** `tx_sanity_check` is deleted (§8 rows
  S1–S3); engine rules are always on.
- **`do_not_relay` deleted.** A submitted tx is an offered tx; relay is
  daemon-owned (§5). Checked against the staged-broadcast design, not just
  current callers: SP-T4's `P`-submitter posts via
  `shekyl-rpc-client` with no relay suppression
  (`docs/design/ARCHIVAL_BOND_2D2_SP_T4_BROADCAST.md:52`), and no other
  wallet-side design consumes admit-without-announce. Test harnesses that
  want pool-insertion-without-relay use regtest daemon configuration, not a
  public wire knob. Reversion clause in §11.

### 2.5 Per-cause wallet dispositions (D5 + F28)

| Verdict / cause | Wallet disposition |
| --- | --- |
| `Accepted` | Pending-tx enters *awaiting confirmation*; watchdog (§5.3) takes over. Outputs move to the awaiting-confirmation lock state (§2.6: persisted, dual release paths) — **not** marked spent at submit-accept (the current `local_pending_tx.rs:775-807` behavior moves to refresh-authoritative confirmation; PR-4). |
| `AlreadyInPool` | Same as `Accepted` (identity fact: the bytes are held). Resolves prior transport ambiguity for this txid. |
| `Queued` | Same as `Accepted`: the bytes reached the daemon, which holds them and has not judged them yet. The awaiting-confirmation lock is placed, and the watchdog's resubmit-same-bytes (§5.3) collects the verdict. A probe answered `Queued` changes no sight and raises no alarm; the next chain advance offers the bytes again, as for `ReferenceNotFound`. No new wallet state: a restart while queued is a send from an earlier session. An offer the pool loses (the node stopped, or the client's key was removed and enrolled again) is queued again by the next offer, and one whose reference ages out comes back `Rejected` on it. The staking records are not in the watchdog's journal. A bond post, a claim, an exit and a drain are offered again by one owner, the P-scan's dispatch tick (`pscan/offer.rs`, `ARCHIVAL_BOND_WI3_DISPATCH.md` §3.4), until each is judged or ends at its end date. A claim answered `Queued` does not count as made: its persona stays due, so one that ends with no verdict is claimed again. The offer book keeps an admission apart from a refusal (`OfferStanding`). A claim the node admits on a later offer completes a serving persona's evaluation of the close it was sent for, and of no later one. An answer leaves the book with its record. A refusal whose cause could not be saved is written on the next check and is not sent again. No surface folds `Queued` into a broadcast: every outcome that reports a submit has its own arm. |
| no verdict: `bound.queued` | The daemon did not take the bytes and did not judge them. Every other refusal of the call is an answer the wallet did not get; this one is typed (`TxSubmitOutcome::NotTaken`). The inputs stay locked, the bytes stay in the journal or the sealed record, and the next check offers them again. The user's call answers `-29107`, as after a lost answer: the send is the wallet's to settle. No sight changes and no alarm is raised. |
| `AlreadyInChain{height}` | Confirmation observed by verdict; refresh remains the settlement authority (reorgs happen — the verdict authorizes lock-lifecycle transitions only). Outputs enter the awaiting-confirmation lock in **both** height cases (fund safety first: no selectable window either way); `height` decides the **release path** (F40). *(a) `height` > wallet synced height:* the ordinary §2.6 path-1 release — refresh reaches the confirming block and settles spent-marking; baseline the lock at `height`, not at current daemon height — **clamped to the wallet's own synced height** (amended 2026-08-04, `feat/w4b-submit-verdict`). The claim is untrusted (§7.2). A fresh projection is unread, and an unread sight is asked on the next chain advance without reading the baseline, so an unreachable claim (a lying remote node, a reorg-confused daemon, `u64::MAX`) cannot park the status probe. The clamp keeps that height out of the journal. An in-chain sight counts the proof-life ceiling from the baseline a probe records, and a baseline the wallet has not reached would make that wait unmeasurable if it were the one recorded. Only the persisted baseline is bounded; the raw claim still selects between (a) and (b), still rides `RescanRequest.claimed_height`, and still reaches the consumer on the verdict. *(b) `height` ≤ wallet synced height:* refresh already passed that height without observing the spend — path-1 release is unreachable by construction (the FOLLOWUPS stranded-lock wedge). Enqueue a **targeted re-scan** of the window around `height` (the reorg-heal machinery — the wallet's view of that height is stale or divergent); the re-scan re-observes the spend and settles refresh-authoritatively. A failed re-scan **never releases** (F40-R1: release is refresh- or watchdog-authoritative only); it falls through to the F31 resubmit-as-status-query for a fresh definite verdict, and consecutive fruitless daemon-directed re-scans are breaker-bounded (F40-R2, F28/F37 family) → operator alarm. Every exit is verdict, confirmation, or operator alarm — no silent strand, no daemon-steered release. |
| `Rejected{Malformed}` | Release locks, surface, **one-shot rebuild**: if the rebuilt tx also returns `Malformed`, escalate to operator alarm — two independent builds rejected as malformed is a systematic wallet/daemon rule disagreement, not a bad tx; a third silent build burns fees and multiplies linking-tag artifacts (§7.1). Never loop. |
| `Rejected{FeeTooLow}` | Release, re-estimate fee, rebuild — **once** (F37; the F28 logic applies verbatim): a second consecutive `FeeTooLow` on the rebuilt tx is a systematic fee-model disagreement (a KAT gap on P2, or sustained pool pressure the wallet's estimate never meets) → operator alarm, never loop. The bound is privacy-load-bearing, not just liveness hygiene: unlike `Malformed`, a fee-driven rebuild can *change the input set* — covering a higher fee may pull in an additional input, so each iteration broadcasts a new tx sharing the original key image **and** revealing a newly co-owned input (F30 linkage plus wallet-clustering, once per loop, under the malicious-relay case of §7.1). Covers the relay floor when the offer is taken, the floor re-checked at admission, and the full pool; under single-egress this verdict carries proof the tx is in neither pool nor chain, so release is safe. |
| `Rejected{DoubleSpendConflict}` | Terminal release. A different tx spends the input; refresh will surface which. |
| `Rejected{StaleRoot}` | A first refusal returns the reservation to `consumer_held`, so the next submit can re-anchor the same inputs. A probe of a send the journal already holds does not rebuild: it stops resubmits and raises the alarm, and the send ends at its end date (§2.6, Rick 2026-12-07). |
| `Rejected{ReferenceTooRecent}` | Timed backoff (min-age is 5 blocks; the wallet built too close to the tip), then resubmit-same-bytes. |
| `Rejected{ReferenceNotFound}` | The daemon has not reached the reference. Offer the same bytes again once it has, on the first submit and on a held send's probe. A synced daemon that still does not know the reference is the same answer (§2.6, Rick 2026-12-07). WITHDRAWN: the earlier instruction to treat that case as `StaleRoot`. |
| `Rejected{ConsensusRule, row}` | Terminal release; no rebuild (the bytes are sound; the chain's state refused them under the named row, and a rebuild meets the same state). BD-Q3 Rule 2 holds the record and its funding to the end date; the wallet records the row (`TerminalCause::ConsensusRule { row }`, pending-post v14) and tells its user "the chain refused it under consensus rule CEN-J15". A premise that moved under the refusal (a competing spend, a duplicate, a stale root) is classified first, in the race order of §3.1 and with its concealment, so a double spend the door refuses as CEN-I7 is still `DoubleSpendConflict`; the row is the verdict only when nothing else moved. Added at 3.63 (the flip; Rick, 2026-10-29): before it, a chain-bound refusal at the pool's commit reached the wallet as an internal fault, a retryable class, and the wallet resent a post the chain refuses every time. |
| `Rejected{Unrecognized}` | Release + one-shot rebuild (the F28 loop-breaker applies). |
| `Err(RpcError)` | The ambiguous case. The journal locks the inputs at the dispatch height and the watchdog re-offers the same bytes. The reservation does not stay in flight (§2.6). |

**Idempotent resubmission is the status query.** Under identity-first
ordering, resubmitting held bytes yields a definite verdict for every stable
state — a relayed-and-mined tx answers `AlreadyInChain`, a pool-resident tx
answers `AlreadyInPool`, a competing spend answers `DoubleSpendConflict`, a
dead tx re-offers and re-verifies, and a tx still queued answers `Queued`. It requires possessing the full tx bytes,
so it adds **no txid-probe oracle** to the public RPC surface; the dedicated
txid-status RPC stays rejected (§7.3).

### 2.6 The awaiting-confirmation lock invariant (F14)

Moving spent-marking off submit-accept (the `Accepted` row above) deletes a
durable `spent = true` write. The state that replaces it must carry both
properties the old write had, or the redesign regresses fund safety *and*
privacy. Binding invariant, enforced by PR-4 and tested in §10 item 8:

1. **Persistence.** The awaiting-confirmation lock state is written to the
   wallet ledger with the same durability the old spent-marking had (the
   AEAD-sealed ledger file, not in-memory session state). If the wallet
   restarts between `Accepted` and confirmation and the state were
   in-memory, the outputs become selectable again and the wallet builds a
   second tx over the same inputs — **the same key image** — which by §7.1's
   mechanization is a broadcast-linkage artifact the wallet inflicts on
   itself. Post-F30 this is a priority-2 privacy regression, not only the
   fund-safety hazard originally filed. The dispatch itself is saved
   before the bytes leave (the send's record with its inputs, its secret
   and its bytes; A19), and the verdict's baseline is saved before the
   submit returns. A send whose verdict never arrived — the process ended
   between the two saves — is locked at open at its dispatch height, as an
   accept would have locked it.
2. **Three release paths, all required.**
   - *Confirmed-present:* refresh observes the tx in the chain → outputs
     transition to refresh-authoritative spent. (The path everyone
     remembers.)
   - *Confirmed-absent:* a tx that is evicted and never confirms must not
     strand its outputs in awaiting-confirmation forever. Release is wired
     to the watchdog's probe (§5.3), not a separate timer. The status
     probe runs on the next chain advance and converts absence into a
     definite verdict (re-offered → the wait restarts on a fresh hold;
     a terminal `Rejected{*}` → release per this table). A `StaleRoot`
     refusal of the re-offered bytes is not a release: it stops the
     watchdog's resubmits of them and raises the operator alarm, and the
     send stays held (Rick, 2026-12-07). A `ReferenceTooRecent` or
     `ReferenceUnknown` refusal is a daemon behind the bytes, not stale
     bytes (`RetryableRejectCause`'s dispositions): it raises no alarm
     and does not ask the user, and the watchdog keeps re-offering the
     same bytes on later advances, since they can be admitted once the
     daemon catches up.
     When the daemon cannot be asked,
     the alarm rung carries the decision to the operator.
   - *Ended:* one height releases without any daemon's word: the send's
     WR-Q3 end date, `end_date(reference_height,
     FCMP_REFERENCE_BLOCK_MAX_AGE)`, final on the wallet's own chain, the
     session's `max_reorg_depth` past it (Rick, 2026-12-07). Past it no
     block on any chain the wallet tolerates can include the transaction.
     The send's record carries its bytes' reference height for this
     (`SendRecord::reference_height`), and the merge that reaches the
     height ends the send (`WalletLedger::end_final_sends`), after the
     scan's confirm edge, so a send whose key image landed is spent, not
     ended. A send no daemon ever answered ends at the same height. A
     verdict that places a lock runs the same end step in the write that
     places it, so a round trip that outlasted the end date ends there.
     No path strands silently: every exit is release-by-verdict,
     release-by-confirmation, release-by-end-date, or operator alarm.
3. **Release is not rebuild authorization.** Releasing outputs makes them
   selectable; it does not authorize an automatic rebuild. For a tx that
   was ever network-exposed (`Accepted`/`AlreadyInPool` at any point), any
   new spend of the same outputs bears the same key image, so the
   escape-ladder ordering (§5.3) and §7.4's
   automatic-actions-are-privacy-neutral rule govern what happens *after*
   release. The confirmed-absent probe is doing for verdict-less
   ambiguity exactly what the §7.1 cool-off knob does for terminal
   verdicts under multi-daemon — the two knobs are siblings, not the same
   knob: verdict-based release is immediate under the single-egress
   theorem (cool-off 0 at V3.0); absence is asked on the next chain
   advance, and the release waits for a definite terminal verdict on
   that probe.

---

## 3. The Rust admission engine

The engine lives in `rust/shekyl-daemon-rpc/src/submit/`. It parses the
submission, runs one pre-gate, and sends one offer to the pool's owner
(`shekyl-mempool`, `src/owner/`). The owner's door judges the transaction.
The engine names the wire verdict from the door's answer and the facts the
owner read ([`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) RV-6, §5a, §5b).
The engine holds no consensus rule, verifies no proof and has no fee gate
of its own (`the_engine_has_no_fee_gate_of_its_own`,
`rust/shekyl-daemon-rpc/tests/submit_engine.rs:485`). Paths below are
relative to `rust/`.

| Part | What it does | Where |
| --- | --- | --- |
| Phase A | Parse and static checks; a failure is `Rejected{Malformed}` before the pool | `shekyl-daemon-rpc/src/submit/phase_a.rs:222` |
| Possession pre-gate | A Release's bond-slot signature, before the offer | `shekyl-daemon-rpc/src/submit/possession.rs:68` |
| The offer | One offer through the caller's door | `SubmitEngine::offer`, `shekyl-daemon-rpc/src/submit/engine.rs` |
| The wait | For the pool's answer, holding no thread | `Offered::answered`, `shekyl-daemon-rpc/src/submit/engine.rs` |
| The facts | Read by the owner at two readings (§3.2) | `shekyl-daemon-rpc/src/submit/facts.rs:289-339`, `shekyl-daemon-rpc/src/submit/reply.rs:48-71` |
| `classify` | The wire verdict from the answer and the two readings (§3.3) | `shekyl-daemon-rpc/src/submit/engine.rs:399-446` |

```mermaid
flowchart TD
    Caller["RPC caller"] -->|"tx_submit (tx bytes)"| PhaseA
    PhaseA["Phase A, on the caller's task:\nsize cap, shekyl-wire parse, byte-canonicality,\nvalidate(), coinbase, unlock time, key-image domain,\nReinstate refusal, canonical txid"] -->|"failure: Rejected{Malformed}"| Caller
    PhaseA --> PreGate["Release only: possession pre-gate"]
    PreGate -->|"failure: Rejected{Malformed}"| Caller
    PreGate --> Offer["one offer through the caller's door:\nthe operator's for the host, the connection's own otherwise"]
    Offer --> First
    subgraph Owner["the pool's owner: one thread, and its proof workers"]
        First["first reading: keyed lookups only"] --> Identity["in chain? in the pool, and the caller may know?"]
        Identity -->|"no"| Form["the transaction's form: tx_form"]
        Form -->|"passes"| Policy["policy step: CEN-M3, M4, M5"]
        Policy -->|"passes"| Worker["a proof worker runs step 1"]
        Worker --> Apply["second reading; claim re-checked;\nstep 2, policy again, admit"]
    end
    Identity -->|"yes: answered"| Classify
    Form -->|"refused: answered"| Classify
    Policy -->|"refused: answered"| Classify
    Apply -->|"answered"| Classify["classify: the answer, both readings, the caller's tier"]
    Classify -->|"verdict, or an internal fault"| Caller
    Classify -->|"admitted only"| Nudge["relay nudge (§4.3)"]
```

### 3.1 Phase spec

**Phase A — parse, on the caller's task, before the pool.**
`parse_submission` (`shekyl-daemon-rpc/src/submit/phase_a.rs:222`) runs, in
order: the blob-size cap (`MAX_TX_SIZE`); `shekyl-wire` parse with exact
consumption; byte-canonicality (the bytes re-serialize to themselves, F24);
`Transaction::validate()` (structural bounds, arm-mixing matrix,
`Null`-ct-iff-coinbase, per-arm archival bounds); the explicit coinbase
refusal; the pool-policy static `unlock_time == 0` (row P1); the shape class
(spend, bond post, emission) and its statics; the key-image domain
(canonical encoding, not the identity, in the prime-order subgroup; row M8);
the Reinstate refusal; the canonical txid (§3.4). Any failure is
`Rejected{Malformed}`, and nothing reaches the pool. Working hypothesis,
**matrix-pending, not settled** (round-5 minor b): coinbase-reject is the
only live `tx_sanity_check` residue to reproduce; §8 rows S1–S3 are the
gate. (The decoy-median heuristics are vacuous on Shekyl: they operate on
`key_offsets`, which FCMP++ consensus requires empty, §8.8.)

**The Reinstate refusal (rule 21).** No wallet builds a Reinstate bond post.
Phase A refuses one `Malformed` under that reopening criterion: a producer,
and a ruled fact set for it (`phase_a.rs:450-467`;
[`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) §5b point 1). The refusal is
not a safety rule: the pool's door judges a peer's Reinstate and can admit
it. A `HoldingsUpdate` (discriminant 3) is refused at decode.

**The possession pre-gate (§8.7.1.1 UB0).** For a Release, the engine
verifies the bond slot's signature against the key the slot presents, and
the vin statics, before it offers (`engine.rs:347-359`,
`possession.rs:68`). It reads no daemon fact. The door's step 2 runs the
Release's last-served scan; without the pre-gate, anyone could copy the
record's public `bond_spend_pk`, sign with garbage and buy that scan with
each submit. Three tests assert that no offer reaches the pool: a forged
debit signature, a malleated funding signature and a vin the statics doom
(`rust/shekyl-daemon-rpc/tests/submit_verifier.rs:2201`, `:2286`,
`:2313`).

**The offer.** The engine sends one offer (`SubmitEngine::offer`). Who is
asking is the door's, never the caller's claim. The host's administrator (`shekyl-daemon-rpc/src/authority.rs:119`)
offers through the `OperatorDoor`. Any other caller offers through its
connection's own `OutsideDoor` (`Outside::Rpc`, made by
`submit::connection`). Each parses and offers one submit at a time, every
host connection together and each other connection by itself, so a source
has one blocking thread at most. The turn ends with the offer and never
covers the wait: held until the answer, one submit being judged would hold
every later one before the pool saw it, and a wallet on the node's own host
would lose all its sessions to it. A door's bound is one message's worth
(§4.1), and it is what limits a source's offers. Both doors carry the offer as a stem
(`engine.rs:251-262`): an admitted submission is this node's origin.

**The wait.** The pool holds an offer unanswered for as long as the node is
behind, so a submit holds nothing that other calls need while it waits. The
parse and the offer run on a blocking thread and give it back. The wait for
the answer, and for a turn, is a task's and holds no thread
(`Offered::answered`, `tx_submit`). The RPC runtime has one blocking thread
and every chain read needs it, so a wait there stops them all. The
method finishes when its caller hangs up, and its connection is counted until
it has ([`RPC_CHANNEL.md`](RPC_CHANNEL.md) §6.3). The task is the submit's own,
so a revoked session's dropped call does not cut it short either. The server's
stop does. It drains every running call before the pool is
stopped, so it first ends the submits still waiting
(`submit::clear_production`), each with the fault `PoolStopped` (§4.2).

**The owner's order, for every offer from every source**
(`shekyl-mempool/src/owner/relayed.rs`, `take_offer` and `apply`;
[`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) §5b, rulings A to D, and §5g):

1. The first reading: keyed lookups only (§3.2).
2. In chain: answered `Duplicate(OnChain)`.
3. In the pool, and the caller may know it (the operator, or an entry this
   node shows): answered `Duplicate(InPool)`. An entry this node holds
   unpublished is no duplicate to a caller who may not know it
   (`Pool::duplicate` under `ReadScope::Shown`): the offer falls through,
   and the chain's read is made as for bytes the pool does not hold.
4. The transaction's form (`tx_form` at `TxSlot::Lone`: bytes only, no
   signatures or proofs; Rick, 2026-12-01). A refusal is answered here as
   step 1's would be (`Judged::Stateless`), so a peer's other waiting
   offers go with it (A5), and a transaction both malformed and underpaying
   is malformed: a peer cannot keep its session open by underpaying.
5. The policy step (CEN-M3, M4, M5) over the relay floors, read once per
   tip. A refusal is answered here.
6. A proof worker runs the door's step 1: form again (no rule moves: it is
   the first thing the proof step runs), signatures, and the proofs against
   the claim read off the chain.
7. The owner reads again, re-checks step 1's claim (a claim that moved goes
   back to a worker), and admits through `Pool::admit_from`: the duplicate
   check, the pool's room (CEN-M10), step 2 (the chain-bound rows and the
   key images of what the caller may know) and step 3 (the policy again),
   walked in `Pool::walk_fresh` (`shekyl-mempool/src/pool.rs:398-446`,
   `shekyl-mempool/src/pool/fresh.rs`, `shekyl-mempool/src/door.rs:154`).
   After a walk that finds room, an offer from a caller who may not know
   that is, or conflicts with, an entry held unshown is concealed and
   nothing is held (F41, §3.1).
   The answer carries the second reading.

Before the proofs nothing runs whose answer or cost depends on what this
node holds unpublished. A form or fee refusal costs no proof (§5b points 3
and 5). The policy step at 7 catches a floor that rose while the proofs ran
(F34).

**Who pays for the proofs** (ruling C, §5b). A duplicate skips them only
when the answer is one the caller may already know: in chain, shown, or the
operator's own. A concealed offer pays in full. The kept proof results
of RV-8 serve a peer's resent broadcast only; no RPC offer and no stem takes
that path (`take_offer`, the `Source::Peer` and `Carriage::Broadcast` test).

**Identity category (tier-gated disclosure).** The caller's tier is the
disclosure boundary for Dandelion++ embargo state (`SubmitCaller`,
`engine.rs:154-163`): `Owner` for the host's administrator, `Foreign` for
anyone else. The facts carry two presence facts (§3.2): `in_pool` (every
entry the reading may see) and `in_pool_broadcast` (the entry is shown).
`disclose_pool_presence` (`engine.rs:200-209`) is the single decision:

- **Owner** sees every entry. The F31 resubmit-as-status query returns
  `AlreadyInPool` during the embargo.
- **Foreign** sees only shown entries. A duplicate held unpublished
  (`in_pool && !in_pool_broadcast`) is **concealed**: it pays the proofs
  (step 3 of the order falls through) and is judged as fresh bytes are.

The pool judges a foreign caller's offer against what the caller may know,
so its answer is the one these bytes would get if this node held nothing
unshown: the walk's refusal (a reference aged out, the floor, a full pool),
or `Accepted` when the walk found room. An offer that is, or conflicts
with, an entry held unshown and that the walk found room for is
`Admission::Concealed`, and the engine names it `Accepted`, what an
admission is told (`classify`, `engine.rs:399-446`). A key image whose
spender this node holds in its stem phase (`KeyImageConflict::Embargoed`)
is `DoubleSpendConflict` to the owner (`engine.rs:580-585`); a foreign
caller was judged without it. Tests:
`a_concealed_answer_is_the_fresh_answer_under_every_public_change` and
`an_embargoed_conflict_is_the_owners_alone`
(`rust/shekyl-daemon-rpc/tests/submit_engine.rs:639`, `:586`), and over the
pool's owner and the production proofs
`a_foreign_caller_is_told_nothing_the_stem_phase_holds` and
`a_full_pool_answers_a_stem_duplicate_as_a_fresh_spend_at_its_rate`
(`rust/shekyl-chain-ingest/src/pool_submit_tests.rs:360`, `:450`).

This closes the stem-presence oracle. A Dandelion++ stem relay holds the
bytes; a fast `AlreadyInPool` against a full-verify `Accepted` on the public
endpoint would map the stem path back toward the origin. Relay-state
visibility tiers exist for foreign queries for the same reason pool reads
have them. A residual timing delta remains, named below.

**Constant-work-on-Conceal (F41, invariant).** The oracle closure holds only
if a concealed offer is indistinguishable in time as well as in verdict.
It is by construction: a concealed offer takes a fresh offer's path
through steps 4 and 5, and the RPC path keeps no proof result. The coupling
every future change must satisfy:

> **F41.** Any cache, memoization, or fast path added to the submit
> route must either **exempt** the concealed path (a foreign caller's
> submission whose bytes are pool-resident unpublished runs the full proofs
> regardless of any kept result) or **equally delay** it to full-proof
> cost. A perf/caching PR touching submit that does not cite F41 and
> demonstrate one of the two is rejected on review.

The work is counted on the proof workers: a concealed offer and a fresh
offer of the same shape run the same number of step-1 runs (§10 item 9a).
F41 is a timing property, and types do not prove timing. Each vector is
held where its layer can hold it:

| Vector | Enforcement | Artifact |
| --- | --- | --- |
| A fast path in the owner that answers a concealed offer before the proofs, or after them and before a fresh offer's work | The order above: an answer before the proofs requires that the caller may know it (`take_offer`), and kept proof results serve peers' broadcasts only. The structural seal (`POOL_OWNER_ROUND.md` §5f): the concealed answer is `Admission::Concealed(FreshWork)`, and only a walk that found room (`Pool::walk_fresh`, `rust/shekyl-mempool/src/pool/fresh.rs`) builds a `FreshWork`. An unsealed duplicate the engine would have to conceal, and a CEN-I7 refusal told to a foreign caller on a stem spender alone, are `EngineFault`s | §10 item 9a and 9c; the compile-fail case `a_concealed_answer_needs_the_walk.rs` |
| Response memoization in the transport, above the engine | Named assumption and its own test | §10 item 9b |
| A data-dependent shortcut inside the proofs | Tested residual (necessary, not sufficient) | §10 item 9a |

DoS relief is per source, never a cache. An RPC caller is bounded by its
own per-source bound and by the relayed lane's turns (§4.4). The
operator is one source among the others, with no priority (A1).

**After the proofs: one rule, sealed (Rick, 2026-11-29; `POOL_OWNER_ROUND.md`
§5f).** An offer from a caller who may not know what this node holds
unshown is judged against what it may know: step 2 reads the chain and the
key images of the shown entries only (`ReadScope::Shown`). The pool keeps
that map beside its whole one, so a lookup is one read either way. After a
walk that finds room, one final check against the entries held unshown
(`Pool::hides`, every lookup run whatever the earlier ones found): an offer
that is one, or conflicts with one, is `Admission::Concealed(FreshWork)` and
nothing is held; otherwise it is admitted. A conflict with a shown entry is
public, refused at I7 and told as `DoubleSpendConflict`. A duplicate is one
case of the rule, so the seal has one path. The operator is judged against
everything the pool holds (`ReadScope::Held`) and is told both.

Step 2's view adds nothing but key images: one emission claim per `(P, E)`
and one bond post per persona (CEN-G9, G10) are asked at template
selection, never at the door (`shekyl-mempool/src/template.rs`), and the
engine's claim-slot facts read the chain's bond record. A held entry's
claim slot reaches neither.

**The residuals, disclosed.**

- **What the walk does not do.** A concealed offer holds nothing: no
  insert, no eviction, no admitted-tip note. These are map writes, against
  step 2's reads.
- **What follows the submission.** A fresh submission is stemmed out
  afterwards; a concealed offer sends nothing. An adversary that is both an
  RPC caller and one of this node's peers may notice the difference. Not
  fixed (the round's §6).

**Classification precedence.** `classify` names the verdict
(`engine.rs:399-446`; the full map is §3.3). The door decides, and the facts
only split one refusal into the wire causes it can stand for (§5b point 2).
Where one refusal can have several causes the order is most terminal first,
and the order is load-bearing (round-6 minor a):

1. **Settled identity (F40).** In chain at the second reading:
   `AlreadyInChain { mined_height }`.
2. **Pool identity, tier-gated.** `AlreadyInPool` where disclosed;
   otherwise the refusal stands as it would for bytes the pool does not
   hold.
3. **A competing consumption.** Another transaction spends one of the key
   images (`KeyImageConflict::Other`); a claim slot is taken (a bond record
   exists for a JoinMarket's persona, or a Release's record held the
   debited balance at the first reading and does not at the second; §8.7.1
   BP3, §8.7.1.1 UB2); an emission's claim slot is taken (§8.7.2 E6).
   `DoubleSpendConflict`.
4. **The reference, by hash.** The facts look the reference block up by
   hash. A block hash commits to its prefix chain, so a reorg shows as a
   reference the chain does not hold at the second reading (F21). Unknown
   at both readings: `ReferenceUnknown`. Known at the first reading and unknown at the second,
   or at another height or root: `StaleRoot`. Outside the age window
   (`ref_age_window`, `engine.rs:230-244`): `ReferenceTooRecent` or
   `StaleRoot`. A declared tree depth of zero, or deeper than the tree at
   the reference: `StaleRoot` (`reference_cause`, `engine.rs:468-491`).
5. **Fee.** A relay-floor refusal (CEN-M3) is `FeeTooLow` only when the
   reference stands; otherwise item 4 names it (ruling B). The wallet treats
   `FeeTooLow` as terminal and releases its locks
   (`rust/shekyl-engine-core/src/engine/transaction_submitter.rs:268`), so
   an out-of-window reference must not reach it as a fee refusal. A full
   pool (`PoolFull`, CEN-M10) is `FeeTooLow`.
6. **The row.** A refusal no fact splits is its row's own cause (§3.3).

When several premises moved at once, the wallet hears the most terminal
fact. A reorg plus a competing spend is `DoubleSpendConflict`, never
`StaleRoot`, which would cost a proof rebuild and a second round trip.

**Races are facts that moved between the readings.** The first reading is
the baseline a moved premise is measured against. A key-image conflict at
the first reading alone is never a verdict
(`a_first_reading_key_image_conflict_is_not_a_verdict`,
`rust/shekyl-daemon-rpc/tests/submit_engine.rs:340`): the door's refusal
names the rule, and the second reading names the cause. The race suite is
§10 item 2.

### 3.2 The facts at two readings

The owner reads the facts twice for every offer and hands each reading to
the submit's reply, on the owner's thread (`OfferReply`,
`shekyl-mempool/src/owner/reading.rs:231`; `SubmitReply`,
`shekyl-daemon-rpc/src/submit/reply.rs:29-71`). `gather`
(`shekyl-daemon-rpc/src/submit/facts.rs:289-339`) builds one
`SubmitFacts` (`facts.rs:76-105`) from each.

**The first reading** happens when the owner takes the offer, before any
signature is checked. It is handed keyed lookups only (`FirstReading`,
`shekyl-mempool/src/owner/reading.rs:185`): the tip, a transaction's height, a key image, a block's
height, the root and depth at a height, a bond record. Nothing that scans
runs for a caller who has proved nothing (ruling D); the type holds it. Its
pool view is scoped to what the caller may know: every entry for the
operator, shown entries for anyone else (`KeyedPool`). When the chain cannot
be read at the first reading there is no baseline, and a reference the
second reading does not know is `ReferenceUnknown`.

**The second reading** comes with the answer (`Facts`,
`shekyl-mempool/src/owner/reading.rs:207`). An
answer given before the proofs (an identity answer, a form or policy
refusal)
carries keyed lookups again, as far as the caller may know (`Facts::Keyed`):
an answer that costs nothing does not read what the proofs pay for. An
answer after the proofs carries the same keyed chain (`KeyedChain`, so a
transaction's height is the snapshot's and never a view that cannot say)
and every pool entry (`PoolFacts` for `RelayView`,
`shekyl-daemon-rpc/src/submit/facts.rs:250-259`).
The pool's room and the relay floor are the walk's to answer, not facts (§3.1).

| Fact | Meaning | Read |
| --- | --- | --- |
| `in_pool` | The txid is in the pool, as far as the reading may see | both readings |
| `in_pool_broadcast` | The txid is in the pool and shown | both readings |
| `origin_publication` | This node's origin hold on the relay's clock: `Held`, `HeldOverdue`, or none | both readings |
| `in_chain` | `Some(height)` iff the txid is in the main chain, confirmed at `height` (F40) | both readings |
| `key_image_conflicts` | Per key image, in submission order: `Free`, `OwnTx`, `Other`, `Embargoed` | both readings |
| `reference` | Height, root and tree depth at the reference, iff the block is known by hash | both readings |
| `chain_height` | The chain's block count, the age window's basis | both readings |
| `bond_record_exists`, `bond_record_bonded_total` | A bond post's record; a Release's balance | both readings, bond posts |
| `emission_claim_conflict` | The emission's claim slot is taken | both readings, emissions |

A key image's class (`facts.rs:249-267`): spent on the chain is `Other`. In
the pool, a spender that is this transaction is `OwnTx` when shown and
`Free` when held unpublished; another transaction's spend is `Other` when
shown and `Embargoed` when held unpublished.

### 3.3 From the door's answer to the verdict

`classify` (`shekyl-daemon-rpc/src/submit/engine.rs:399-446`) matches on
the door's answer. The facts only split it. An answer that is not a
judgement, or a cause whose facts could not be read, is an internal fault
(§4.2), never a guessed verdict.

| The door's answer | The verdict |
| --- | --- |
| `Admitted` | `Accepted`; the relay is nudged (§4.3) |
| `PoolFull` | `FeeTooLow` |
| `Duplicate(OnChain)` | `AlreadyInChain` at the second reading's height; no height is a fault (`FactsUnread`) |
| `Duplicate(InPool)` | `AlreadyInPool` with the disclosed relay state where the tier discloses; otherwise a fault (`Unexplained`): the pool judges a duplicate it must not disclose as fresh bytes (§3.1, F41) |
| `Concealed` | `Accepted` to a foreign caller, what an admission is told (§3.1); a fault (`Unexplained`) to the owner, from whom the pool never conceals |
| `Refused(Policy)`, CEN-M3 | The reference's cause (§3.1 item 4), else `FeeTooLow` |
| `Refused(Policy)`, CEN-M4 or M5 | `Malformed`: the extra cap and the unlock time are fixed by the bytes |
| `Refused(Stateless)`, a proof row (CEN-I15, J26, J27) | `StaleRoot` when the declared depth is not the tree's at the reference, or the reference is unknown; `Malformed` otherwise |
| `Refused(Stateless)`, any other row | `Malformed` |
| `Refused(Chain)` | A moved premise, in the order of §3.1 items 1 to 4; otherwise the row's own cause, below. CEN-I7 told to a foreign caller on a stem spender alone (`Embargoed`, no `Other`) is a fault (`Unexplained`): the pool judged that caller without it |
| `Refused` carrying an admission | Fault (`Unexplained`) |
| `Ignored` | Fault (`PastBound`): one connection's submits are taken one at a time, so this is a defect |
| `Dropped`, `Fault` | Fault (`PoolFault`); nothing is released |
| No answer | Fault (`PoolStopped`) |

A chain row's own cause (`chain_row`, `engine.rs:627-650`):

| Row | Cause |
| --- | --- |
| CEN-I7 | `DoubleSpendConflict` |
| CEN-I10, I11, I13 | The reference's cause, else `StaleRoot` |
| CEN-J14 | `DoubleSpendConflict` with a bond record present (BP3), else `Malformed` |
| CEN-J25 | `DoubleSpendConflict` with the emission claim slot taken, else `Malformed` |
| CEN-J13, J16 | `Malformed` |
| CEN-J21, J27 | The reference's cause, else `Malformed` |
| Any other row | `ConsensusRule(row)` (§2.5; Rick, 2026-10-29) |

A proof refused at the tree's own depth is the bytes' fault, `Malformed`: a
depth embedded in the proof that differs from the declared depth is fixed
garbage that no rebuild repairs. A declared depth the tree does not have at
the reference is `StaleRoot`, rebuilt against a fresh root (§5b point 4;
`a_declared_depth_that_is_not_the_trees_is_a_stale_root`,
`rust/shekyl-daemon-rpc/tests/submit_engine.rs:410`).

The causes that release the wallet's locks (`Malformed`, `FeeTooLow`,
`DoubleSpendConflict`) are named only from the door's refusal and facts
that were read. An answer the engine cannot name is a fault, which releases
nothing.

### 3.4 Txid authority (F24)

There is one txid: `shekyl-wire`'s (`Transaction::hash`,
`rust/shekyl-wire/src/transaction/txid.rs:172-174`). Phase A computes it
over bytes it has proven canonical, so no second encoding of the same
transaction exists (`phase_a.rs:240-250`, `:470-472`). The pool keys its
entries by the same function, and the relay's pool door refuses
non-canonical peer bytes by the same test
(`rust/shekyl-node/src/pool_door.rs:170-181`). The frozen-hex KAT in
`shekyl-rpc-types` (`rust/shekyl-rpc-types/tests/txid_kat.rs`) pins the hash
against vectors captured from the C++ daemon (§10 item 1). Faults on this
path are internal faults, never verdicts (§4.2).

### 3.5 Admission choke point (F25, F33)

What the pool holds feeds block templates, so an entry held without its
proofs would be a consensus-integrity hazard. Discipline:

1. The pool's owner alone holds the pool: one thread
   (`shekyl-mempool/src/owner/core.rs`). An entry enters the pool at one
   site, `Pool::hold`, called from `Pool::admit_from` once the door's
   `judge` admits (`shekyl-mempool/src/pool.rs:441`,
   `shekyl-mempool/src/door.rs:154`), and from the test-only `plant`
   (item 5).
2. The step-1 pass `admit_from` uses for an offer is one the owner
   re-checked under the claim read at the second reading
   (`StatelessPass::holds_under`, in `apply`). A pass whose claim moved
   goes back to a worker; the owner's thread never runs a proof.
3. The pass and the bytes do not part. A worker runs step 1 over the
   `Arc<Transaction>` the owner holds, and the owner admits that same body,
   so a pass cannot be presented for other bytes.
4. Kept proof results (RV-8) are the owner's own passes for peers'
   broadcasts. They are cleared when the tip moves and bounded
   (`KEPT_PROOF_RESULTS_MAX`).
5. `Pool::plant` holds an entry without the door for tests of what the pool
   does with what it holds. It compiles only under
   `cfg(any(test, feature = "owner-test-seams"))` (`pool.rs:665-675`), a
   feature enabled only on dev-dependency edges.

---

## 4. The offer seam

The engine and the pool's owner meet at one offer. No lock, foreign
function or shared structure crosses between them: the pool's state is the
owner's thread's alone, so lock order (F1), lock scope (F15, F18) and
struct compatibility (F26) hold by construction.

### 4.1 The door

`OfferDoor` (`shekyl-daemon-rpc/src/submit/engine.rs:246-262`) is where a
submit's offer goes: the `OperatorDoor` for the host's administrator, the
connection's `OutsideDoor` for anyone else (§3.1). A door is made for one
source and one view (`shekyl-mempool/src/owner/doors.rs` module doc). It
charges its source's own bound, one message's worth, before anything reaches
the owner. An `OutsideDoor` is made per connection and dropped with it, or
with the connection's submit if one is still running then
(`submit::SubmitConnection`).

### 4.2 The reply, the answer and faults

The offer carries an `OfferReply` (`shekyl-mempool/src/owner/reading.rs`). The owner calls
`first_reading` when it takes the offer and `answered` with the `Answer` and
the second reading (§3.2). The submit's reply names the verdict through
`classify` and sends it back to the waiting engine
(`shekyl-daemon-rpc/src/submit/reply.rs`).

A caller's offer the owner cannot judge at once is told so through
`queued`, once, as the owner goes idle with the offer still waiting: in its
lane while the node is behind or no worker is free for it, or waiting to be
proved again because its claim moved (`tell_callers_queued`,
`shekyl-mempool/src/owner/core.rs`). The owner asks at the wait, not on
arrival, because chain work or a rerun can take a worker that was free when
the offer arrived. The call then answers `queued`, and the reply keeps the
txid in the engine's `PendingTxids` until its verdict: a second offer of
the same bytes answers `queued` without reaching the pool. The reply pays
what it owes at the verdict on whichever path the offer ends: the txid
leaves the set, an admission nudges the relay (§4.3), and the verdict goes
to the call, or to the log when the call already answered.

The source is the caller's client key, not its connection (Rick,
2026-12-21). The listener takes the key's one place at the pool as a session
registers, under the sessions' lock where the enrollment is read again
(`submit::client_place`), and `rpc_client_remove` gives it up under the same
lock (`submit::forget_client`), so a removed key holds nothing once its last
session has ended. The pool is told a number for the key, never its
fingerprint. A queued offer ends in one of four ways: its verdict, its
reference block aging out, the key's removal, the node's stop. The owner
asks the age as an offer starts to wait, and of every caller's waiting offer
once the tip has moved (`end_aged_offers`,
`shekyl-mempool/src/owner/relayed.rs`): a reference older than CEN-I11's
window at this tip is one no later block can admit, so the offer ends
(`Answer::AgedOut`), its bytes go back to the key's bound, and no proof is
run. An offer of such bytes to a node that is behind is refused at once
rather than queued.

An internal fault is never a verdict (`EngineFault`, `engine.rs`): the
pool stopped, the pool could not judge the offer, the facts could not be
read, or the answer was a refusal carrying an admission. The handler
surfaces it as `daemon.internal`, stage `submit` (`mod.rs`), the client's
`Err` arm. A daemon defect is never converted into a wallet rebuild. An
offer past its source's bound is not a fault: its queued offers hold the
bound, and it is refused `bound.queued` (`NoVerdict`).

### 4.3 The relay nudge

The submit's reply calls `RelayNudge` (`engine.rs`) with the txid and bytes
of a submission the pool admitted, and only then, as the verdict is given
(`reply.rs`): a queued submission's call has already answered, and its
admission is nudged all the same. The
node supplies the nudge (`install_submit`,
`shekyl-node/src/open_network.rs:288`). The nudge is latency only: the
owner also emits `PoolEvent::Admitted` with its source and carriage, and the
embargo and the periodic relay loop are the guarantee (§5.2).

### 4.4 What bounds the work (F39)

Verification is bounded by the owner's proof workers
(`shekyl-mempool/src/owner/lanes.rs`, `PROOF_WORKERS = 3`; Rick,
2026-12-01, from the floor session `BA-T48`: a constant, never scaled by
the cores, because the embargo is derived from the relayed lane's wait on
the floor device). The owner's thread never runs a proof (RV-3). It does
run each relayed offer's form check (§3, step 4), and an offer answered
before the proofs holds no worker, so the workers alone would not end a
pass: the owner takes at most `OFFERS_PER_SERVE` relayed offers before it
reads its inboxes again, the node's own before the outside one
(`shekyl-mempool/src/owner/core.rs`; eight, sized on the floor device so a
pass of such answers costs no more than one relayed proof). Two lanes share the workers: the chain's, served first and holding
one worker nothing else takes, and the relayed lane, where every peer
session, RPC client key and the operator is one source and sources take
turns, one transaction each (A1; `lanes.rs:6-29`). Each source has its own
bound and no shared figure refuses anyone. An RPC caller is bounded by its
client key's bound and the lane's turns, and the enrolled keys bound the
sources: a client cannot grow its queue by connecting again. A queued offer keeps its bytes charged to that bound
until it is judged, so the bound is also the cap on a caller's queued
offers: memory stays what it was, one message's worth per source.

---

## 5. Liveness ownership — the named hand-off (F20 final form)

> **Liveness policy is wallet-owned; the daemon guarantees only honest
> reporting plus the Dandelion++ fail-safe.**

Daemon messages *inform* wallet refresh decisions; they never *drive* them.
A staking / shard-serving wallet and a plain wallet need not share refresh
periodicity — that is wallet policy, decided by the wallet from its own role
and state; the daemon is not consulted. This sentence is the contract
boundary between this plan and the wallet plan, stated here so the
wallet-side obligations cannot fall into the seam between documents.

### 5.1 Why the split is an improvement, not a reshuffle

Keying the wallet's liveness decision on **chain-confirmation observation**
is trustless where a daemon-reported `diffused` bit was trusted metadata: a
malicious daemon can forge a relay claim; it cannot forge the tx confirming
(the wallet cross-checks refresh data). Deleting the relay-claim channel
forces the wallet onto the observable fact, advancing priority-2 and
de-risking the multi-daemon reopen in advance.

### 5.2 Daemon-side guarantees (each source-verified)

1. **Origin re-send, then residence.** The relay re-sends the node's own
   transaction only on its embargo: each stem send arms a deadline drawn
   from the same timer a relayed stem draws, a floor plus a memoryless
   draw (mean 568 s on Tor and 230 s on clearnet at the shipped terms,
   never sooner than 57 s and 36.5 s); the first fire
   re-stems to the source's alternate, the second fluffs and publishes
   (`shekyl-relay` `graph/embargo.rs`). An origin that never sent is
   re-planned every 300 s, at once on turning synchronised and at once on
   a new session. There is no periodic re-broadcast after publication.
   The pool then holds the transaction until its reference leaves the
   window (`REFERENCE_BLOCK_MAX_AGE`, CEN-M10, `shekyl-mempool`
   `evict.rs`) or a cheaper-first eviction makes room under the cap; it
   has no lifetime of its own. A transaction an honest wallet dispatched
   therefore stays submittable at least `DISPATCHED_PROOF_LIFE`
   (`MAX_AGE − REBUILD_AT`, 50 blocks) and at most
   `PROOF_VALIDITY_HORIZON` (94 blocks) past dispatch
   (`shekyl-curve-tree` `reference.rs`); a resubmit after that is
   refused `StaleRoot`.
2. **Dandelion++ embargo fail-safe — the irreducible kernel.** The
   black-holed-stem case (an honest node stems to one adversarial peer
   which drops the transaction) is the one failure no wallet policy
   reliably fixes: a wallet resubmission re-enters stem and can hit the
   same peer. Only the embargo guarantees the transaction is eventually
   published. Mechanism, in `shekyl-relay` `graph/embargo.rs`: every stem
   send arms a deadline; the first fire re-stems to the source's frozen
   alternate; the second fire, or a first fire with no live alternate,
   fluffs to every session but the source and marks the transaction
   shown. Every sent stem draws its connector's memoryless embargo, this
   node's own included: once sent, an own transaction is treated as a
   relayed one (Rick, 2026-11-18). A stem that was planned and not
   sent waits under the same embargo and takes the same two steps (Rick,
   2026-12-23). An origin with no safe route, or on a node not yet
   synchronised, is held unsent and re-planned every 300 s
   (`NEVER_SENT_RETRY_MS`), and at once when the node turns synchronised
   or a session is established. There is no periodic re-broadcast after publication, and
   the pool does not re-relay: residence ends when the reference leaves
   the window (item 1). No shipped configuration leaves the embargo
   unarmed. Under an anonymity-network eclipse the fluff still lands in
   the eclipsed outbound set, so the wallet watchdog's operator-alarm
   rung remains the sole effective backstop there (§7.5). The daemon
   records when it armed an origin and, when that state is read,
   reports the hold as `held` or `held_overdue` against
   `origin_publication_budget_ms`, the timer's 1-in-10 quantile over its
   two fires (2,466 s at the shipped terms; the per-fire 1,233 s is pinned
   in that crate's embargo tests). That figure is status only; nothing is
   sent on it. A missing origin row is
   `untracked`, not a hold. The wallet is told that judgment and holds
   no relay constant. The wallet cannot substitute for this
   kernel.
3. **Honest health context.** The wallet's policy needs to distinguish "tx
   stuck" from "daemon has no peers to relay to" and "daemon is behind."
   The existing info surface's peer/connection counts and
   current-vs-target height are named **contract-accurate** fields this
   design relies on. No new RPC. Trust classification in §7.2.
4. **Pool-state honesty maintenance:** the two F22 fixes (§6) keep
   `AlreadyInPool` meaning "minable or freshly-doomed," never
   "stranded-dead for 3 days."

### 5.3 Wallet-side obligations (PR-4 scaffolding + wallet plan)

- **Role-aware watchdog with a guaranteed-terminating escape from "held."**
  Cadence is role policy (staking vs plain); termination is not — every held
  tx eventually reaches a definite disposition regardless of what the daemon
  claims.
- **Chain-confirmation keying.** The watchdog's success condition is
  confirmation observed via refresh — never a daemon relay claim.
- **Block ceiling (F35).** The ceiling must fire **inside the
  dispatched proof's life** (§5.2 item 1): past `DISPATCHED_PROOF_LIFE`
  the pool may already have removed the transaction and the
  resubmit-same-bytes probe is refused `StaleRoot`, so a later watchdog
  can no longer re-offer the bytes it holds. The default is that life
  minus one block (`PROBE_REFRESH_LAG_BLOCKS`, **Assumption — never
  measured**: the one block the proof-life derivation already leaves for
  a block that lands between the wallet's check and the daemon's
  verdict). Overdue is the daemon's judgment, returned as relay state,
  and it is not a term of this ceiling.
- **Privacy-tiered escape ladder.** The timeout is itself an attack surface:
  an adversary who can delay confirmation (censoring miner, eclipse) can
  force the wallet past its threshold on demand; if the escape auto-rebuilds
  over different inputs, cheap censorship becomes an attacker-triggered
  linkage event (§7.1). The ladder:
  1. **Resubmit-same-bytes** — privacy-neutral (identical bytes, same txid,
     daemon dedups; zero new network artifact).
  2. **Operator alarm** — a human decides.
  3. **Deliberate, alarmed rebuild** — never automatic on timeout.
- **The ladder branches on the daemon's relay state.** One function
  is the alarm policy, called before a probe and again on the sight
  the probe recorded. A probe that second call asks for waits until
  the next chain advance. The owner-tier probe returns held,
  held-overdue, published, untracked, absent, or in-chain. **Unread,
  held, and published under the lookback** are asked on the tick,
  including while the daemon is still syncing: a status read is a
  local relay fact. **Held-overdue** alarms on the tick it is seen.
  The daemon compared the origin's arm time with its publication
  budget (`origin_publication_budget_ms`: the embargo timer's 1-in-10
  quantile over the origin's fires, the cycle count
  `RecoveryBudget::for_cap` prices) at the moment the state was read,
  and the wallet holds no relay constant. Sync does not gate that
  alarm. **Untracked** (pool-resident, no origin row) alarms the same
  way: a watchdog probe is at least one block after admit, so it is
  not the admit race. **Published** measures the fee ladder's lookback
  (`relay_policy().lookback`, shipped as `RELAY_FLOOR_LOOKBACK`,
  **Assumption — never measured**) from the height publication was
  first observed. The first observation does not alarm. Sync gates
  only that published-unmined alarm. **Absent** resubmits, and that
  resubmit is the remedy; the next advance asks about the fresh hold.
  **In chain** waits until the proof-life ceiling, then asks again.
  Under the ceiling it does not read health. The ceiling is the last
  moment the same bytes are still submittable, not the first moment
  the wallet may ask. Block counts and the daemon's clock stay on
  their own questions. A withheld-blocks stall is the
  cadence chain-progress watchdog (`CHAIN_STALL_HORIZON`, 30 minutes, the
  Poisson tail of fifteen missed 120 s targets). It is a wall clock on
  the tick. This ladder leaves that stall where it is. Terminal verdicts
  on the probe (`AlreadyInChain`, `DoubleSpendConflict`, `Rejected{*}`)
  resolve the wait per §2.5/§2.6.
- **Resubmit is a status query, not a relay trigger (F31, source-verified).**
  An owner's in-pool resubmit is answered `AlreadyInPool` when the pool's
  owner takes the offer, before the proofs, and only an admission nudges
  the relay (§4.3) — and the old path behaves identically
  (`core_rpc_server.cpp:1209-1211` is reachable only when
  `tvc.m_relay != none`; the in-pool hit takes the `:1199` branch and
  returns first). This is desirable: on-demand origin re-announcement of a
  pool-resident tx would be an origin-fingerprinting signal, the opposite of
  what a privacy coin wants. The resubmit's value is the definite verdict
  (`AlreadyInChain` / `DoubleSpendConflict` resolve the wait; `StaleRoot`
  stops the resubmits and alarms, and the end date ends the send, §2.6);
  only when the tx is *absent* (evicted, never landed) does resubmission
  re-offer through full admission and fresh relay. Relay re-attempts for a
  pool-resident tx are wholly daemon-owned (periodic loop + embargo). The
  wallet owns the decision to wait or escalate — never the relay pulse.
- **Defense-in-depth demotion.** The watchdog backstops the entire
  daemon-side liveness-gap class (F20 black-hole, F22 stale-ref stranding,
  F23 pool-pressure eviction): none can strand the wallet indefinitely.
  Wallet-facing severity of all three is demoted; their daemon-side kernels
  stand and are fixed as filed.
- **The probe's bytes are saved; a resend after a restart is the
  user's (A19).** The rung-1 probe re-offers the bytes saved on the send's
  record at dispatch (`SendRecord::tx_bytes`), pruned by the record's
  state once it settles (confirmed past the reorg margin, refused,
  presumed dead), never by the held projection, which a send awaiting
  its verdict is outside of. Within one session the probe stays
  automatic. A held send this session did not dispatch — a restart
  crossed its verdict, and the next offer might reach a different daemon —
  is never re-offered by the watchdog: its probe rung is the operator
  alarm (`DispatchedBeforeThisSession`), and the alarm reaches the user
  through the wallet contract (`tx_alarm`, re-derived from the saved
  records at every open, nothing about it stored). The user resends
  (`tx_resend`, which returns the send to this session and its automatic
  rung) or abandons (`abandon_tx`). A held row with no bytes alarms
  `HeldBytesMissing`.
- **The one exception: a stake's funding (SV-Q2 W2, ruled 2026-12-09).**
  A stake's funding saved in an earlier session and still able to land is
  offered again by the wallet, once per session, without the user
  (`SINGLE_STAKE_ENTRY.md` SV-Q2; `funding_fates_resending`,
  `pscan/plan_tick.rs`). Its plan is sealed and waits on exactly those
  bytes, the same txid, so the re-offer is rung 1 and a resend the user
  would make anyway. Its verdict is recorded through the same
  `resend_held` path `tx_resend` takes. A send that landed or can no
  longer land is not offered.
- **`P`-submitter (SP-T4a):** relies solely on daemon-owned relay; there is
  no relay field left to branch on. Confirmed against the SP-T4 broadcast
  design.

---

## 6. Pre-existing defects fixed in PR-3 (F22, separately-scoped commits)

Both exist today independent of this series; both ride PR-3 as their own
commits per [`90-commits.mdc`](../../.cursor/rules/90-commits.mdc).

**Leg 1 — ref-age eviction.** `remove_stuck_transactions` (`tx_pool.cpp:751-803`)
gains: evict when
`chain_height - meta.max_used_block_height > FCMP_REFERENCE_BLOCK_MAX_AGE`.
The meta already carries the reference height for FCMP++ txs
(`blockchain.cpp:3767` → `tx_pool.cpp:326-327`); the sweep already holds both
locks and iterates metas. Closes defect 0.8 (`AlreadyInPool` stranding).

**Leg 2 — template-time ref-age re-check.** `is_transaction_ready_to_go`
re-checks the ref-age window **and** `max_used_block_id` canonicality at that
height before honoring the `fcmp_verified` cache seed. Closes defect 0.9
(mining a block the network rejects). Consensus-hygiene, priority-1.

**Interaction (round-5 minor c), stated so the cost is not a surprise:** a
stale-ref tx is *skipped* by leg 2 at every template build until leg 1's
sweep evicts it — bounded by the sweep interval, and acceptable because the
per-tx re-check is cheap by requirement:

**O(1) requirement (round-5 minor d):** the leg-2 re-check is height
arithmetic on `meta.max_used_block_height` plus one `get_block_id_by_height`
LMDB lookup compared against `meta.max_used_block_id` — the same lookup shape
`is_transaction_ready_to_go` already performs per call
(`tx_pool.cpp:1468-1469`). Never a chain walk. This sits on the mining hot
path; the O(1) property is a review gate for the leg-2 commit.

---

## 7. Threat model

### 7.1 The trust bound, with the rebuild wound mechanized for Shekyl's crypto (F30)

**The theorem:** under single-egress (the wallet's only path for these bytes
is its own daemon), `Rejected{*}` carries the proof that the tx is in neither
this daemon's pool nor its chain — so "reject ⇒ not relayed" holds and lock
release is safe. This is a theorem about single-egress, not a general truth;
it is the multi-daemon reopen's first casualty (§11).

**The attack:** a compromised daemon relays the tx *and* returns `Rejected`,
inducing the wallet to release locks and rebuild over the same inputs. This
attack exists today with the legacy schema (return `Failed`, relay anyway);
the richer verdict neither creates nor cures it. The mitigation is policy —
the escape ladder's no-auto-rebuild rule and a named rebuild cool-off knob
(N blocks of observed absence via refresh before re-spending inputs released
by a terminal verdict; default **0** for the own-daemon V3.0 deployment
model; reopens with multi-daemon).

**What the rebuild actually wounds — stated precisely, because the inherited
framing is false here.** Under ring signatures the rebuild-over-same-inputs
wound is decoy-set intersection: two rings over the same real input,
intersected, unmask it. **Shekyl has no decoys** — FCMP++ proves membership
over the whole chain, so intersecting two proofs of the same input yields
nothing, and a rule-60-aware reader who found an unmechanized "privacy wound"
claim here would rightly challenge it. The rule survives on different and
stronger footing:

> Both spends of one output necessarily carry the **same key image** — that
> is how double-spend prevention works, so the linking tag is public
> per-input by construction (`txin_to_key.k_image`; uniqueness enforced at
> `cryptonote_core.cpp:890-896`, domain at `:906-912`, canonical sortedness
> at `blockchain.cpp:3443-3464`, chain-spent check at `:3517-3522`, pool
> index keyed on it). A rebuild is therefore a **new network artifact bearing
> the same linking tag**: any observer who saw both broadcasts learns "these
> two transactions are the same spender retrying this input" — a
> **broadcast-linkage leak** (timing, origin correlation, retry behavior),
> not an input-unmasking one. It exists precisely when the original
> propagated — which is exactly the ambiguous/malicious-daemon case where
> the wallet is tempted to rebuild.

This is also why resubmit-same-bytes is *strictly* privacy-superior to
rebuild, not merely equivalent: identical bytes are the same txid, the
daemon dedups, and **zero** new linking-tag-bearing artifacts enter the
network. The escape ladder's ordering is a consequence of this mechanism,
not a preference.

### 7.2 Trusted-daemon-metadata rider (F7, extended by F32)

Enumeration of every daemon-reported field the wallet's logic consumes,
with trust classification:

| Field | Consumer | V3.0 (own daemon) | Multi-daemon reopen |
| --- | --- | --- | --- |
| `SubmitVerdict` itself | lock lifecycle | trusted (single-egress theorem) | `Rejected ⇒ safe-release` **dissolves**; cool-off knob activates |
| Peer/connection count | watchdog: tx-stuck vs daemon-peerless | trusted | **untrusted** — a lying "I'm healthy" makes the wallet wait on a non-propagating tx |
| Current vs target height | watchdog published-unmined alarm (§5.3). Not the reference-unknown probe | trusted | **untrusted** — a lying sync height can raise or withhold that alarm. It cannot turn a reference-unknown refusal into a stale root: that probe offers the same bytes again either way (§2.6) |
| Fee params (fee-per-byte, quantization mask) | fee estimation; the `FeeTooLow` re-estimate rung | trusted | **untrusted** — a lying fee oracle griefs: overpay, or an induced `FeeTooLow` loop (bounded by the F37 loop-breaker) |
| Curve-tree roots / chain view consumed at proof-construction time | tx builder (`shekyl-tx-builder`) | trusted | **untrusted** — a lying chain view yields proofs honest daemons reject (`StaleRoot`-shaped griefing); it cannot forge membership, since consensus verifies against canonical roots |
| `AlreadyInChain.height` (F40) | lock release-path routing (§2.5) | trusted (but R1/R2-bounded even here) | **untrusted** — but damage-capped in both directions: lie-high routes to path-1 waiting, and the status probe still runs, because an unread sight does not read the baseline, so the claim cannot park it (bounded liveness cost); the persisted baseline is clamped to a height the wallet has reached. Lie-low routes to a targeted re-scan that finds nothing, **never releases** (F40-R1), falls through to the F31 status query, and is breaker-bounded against repetition (F40-R2 — a lie-low spam campaign is a wallet-work amplifier otherwise; the breaker converts it to an operator alarm). Neither lie can force a linkage event: the lock is placed in **both** branches, so no lie makes the inputs selectable. Categorically a *metadata* row, not a verdict row — the verdict (`AlreadyInChain` itself) is the §7.1-class claim; the height only routes its release |

Round 4 introduced the health-context consumption; F32 caught that the
then-current rider enumerated only the *deleted* relay fields
(`diffused`/`height`/`was_diffused`) while the *newly relied-upon* health
fields went unlabeled; F37 caught the same gap for the fee params the
re-estimate rung consumes, and widened the lens: the wallet's
**construction-time** chain view is daemon-sourced too, so the multi-daemon
reopen is broader than the submit-time fields — the rider now enumerates
both. The rider above is authoritative. Damage cap: because the escape
ladder never auto-rebuilds on timeout and `FeeTooLow` is retry-bounded,
lies in the **metadata rows** (peer count, sync height, fee params, chain
view) degrade **liveness or fees only** — none can force a linkage event.
The verdict row is categorically different: a lying `Rejected` is the §7.1
attack itself, which is why its multi-daemon cell activates the cool-off
knob rather than a mere trust downgrade. Wallet health-based branching is
**own-daemon-gated**; the multi-daemon reopen inherits every row as
untrusted remote metadata exactly as it inherits the relay-field deletions.

### 7.3 Resubmission-as-oracle rider (F7)

The status-query-by-resubmission primitive requires possessing the full tx
bytes — it adds no naked-txid probe oracle to the public RPC surface, which
is why the dedicated txid-status RPC stays rejected. Stated honestly: it is
*weaker* than a txid oracle, not absent — an adversary holding captured tx
bytes can probe pool/chain presence on daemons that expose RPC publicly, and
each probe perturbs (a dead tx is re-offered). Own-daemon deployment makes
this moot; public-RPC operators inherit the same exposure the legacy
endpoint already had.

### 7.4 Censorship-forced-timeout linkage

An adversary who can delay confirmation cheaply (censoring miner share,
eclipse of the daemon's peers) can force any wallet timeout to fire on
demand. The design treats every timeout-triggered *automatic* action as
attacker-triggerable and therefore restricts automatic actions to
privacy-neutral ones (resubmit-same-bytes). Everything linkage-bearing
(rebuild) requires the operator rung. §5.3's ladder is the enforcement.

### 7.5 Anonymity-network black-hole — the embargo's deployment boundary (F35)

> **Status note 2026-08-06** (`DAEMON_RELAY_PRIVACY.md` §41 / §63): this
> section describes the pre-2026-08-01 noise-zone design and is kept as the
> record of why the boundary was drawn. Two facts have since moved.
> **Configuration B (Tor + noise) is deleted** — `proxy::noise` is gone and no
> shipped configuration disables the embargo. And on the surviving anonymity
> configuration the **embargo does arm** (the txpool is told `stem`) while the
> wire runs an outbound-only diffusion with no stem (§63). The wargame below
> survives with one repair: under anon-peer eclipse the embargo now fires a
> forced fluff into the same eclipsed outbound set rather than not existing —
> so the conclusion is unchanged: the wallet watchdog's operator-alarm rung
> remains the sole effective backstop there, and obligations 1–2 stand.
> Once the embargo has fluffed, that backstop is the published-unmined
> alarm, a block count. An origin still holding past its budget is
> `held_overdue`, judged on the daemon's clock.

The F20 resolution rests on the Dandelion++ embargo being *the* mechanism no
wallet policy can substitute (§5.2 item 2). That mechanism **does not run
for the deployment a privacy-maximalist coin most expects**: noise zones
(Tor/i2p) intentionally do not arm the embargo (`levin_notify.cpp:850`,
`tx_pool.cpp:914-915`), by design — an origin fluffing to clearnet because
its anon send stalled would deanonymize itself, which is the exact wound the
noise zone exists to prevent. The absence is correct and stays; what must
not stay is framing it as a parenthetical.

Wargamed: an anon-only node whose out-peers are all adversarial (anon-peer
eclipse) has no embargo — there is no clearnet identity to fluff from — and
the covert-channel re-send cadence re-offers into the same eclipsed peer
set. The tx sits in the pool; watchdog resubmits return `AlreadyInPool`,
which neither informs (the wallet knew) nor propagates (no relay pulse,
F31). Black-hole resistance over noise zones therefore reduces to
**fan-out across all anon out-peers plus re-send cadence — both of which an
anon-peer eclipse defeats — leaving the wallet watchdog's operator-alarm
rung as the sole backstop.**

That is an acceptable end state (the alarm is precisely the "a human
decides" rung, and eclipse is not silently survivable in any design), but
it carries two named obligations:

1. **The block ceiling fires inside the dispatched proof's life**
   (`DISPATCHED_PROOF_LIFE` minus one block), so a probe can still
   re-offer the bytes. That ceiling is when an in-chain observation
   is asked again. A fluffed transaction that stays unmined alarms at
   the fee ladder's lookback, measured from the height publication
   was first observed.
2. **An origin still unpublished past the daemon's own budget alarms as
   held-overdue.** The daemon judges that when the state is read. A
   missing origin row is untracked and alarms the same way. The wallet
   does not time either, and neither alarm waits on a block count.

Cross-boundary honesty: on clearnet the guarantee is "the origin itself
eventually fluffs" (mechanism); over noise zones it is "the operator is
told, in bounded time, that the tx is not confirming" (detection). The
design does not pretend the second is the first.

### 7.6 Untrusted-input surfaces (fuzz obligations)

- **The Rust admission parser (Phase A) is the front-line untrusted-input
  surface** — named fuzz target (§10.6), running `shekyl-wire` parse +
  `validate()` + txid over arbitrary bytes.
- Peer-carried bytes reach the same `shekyl-wire` parser and the same
  canonicality test at the relay's pool door
  (`rust/shekyl-node/src/pool_door.rs:170-181`): one parser, one txid
  (§3.4).

---

## 8. Parity matrix — the contract-freeze gate

The contract (§2) freezes only when every row below has a verified
disposition. Columns: the legacy check, its site, the legacy failure signal,
and the Rust-cutover disposition. Dispositions: **A** = Phase A
(Rust-native, in `shekyl-wire` unless marked port, §3.1); **C** = the door's
judgement: the policy step, step 1 on a proof worker, or step 2 (§3.1, the
owner's order); **B/D** = a fact the pool's owner reads at the first reading
and again at the second, with the door judging and the engine naming the
verdict from the moved fact (§3.2, §3.3); **DEL** = deleted with reason;
**KEEP-P2P** = unchanged on the P2P path (out of scope). Each row's place
at the door, its step and the cause the engine names, is recorded row by row
in [`POOL_OWNER_STEP0_ROWS.md`](../completed/POOL_OWNER_STEP0_ROWS.md). The
§8.7.1.1 and §8.7.2 notes that speak of Phases B, C and D are not
re-verified against the door here; that record is the map.

Rows marked ⚠ **resolve-before-freeze** carry an implementation-time
verification obligation (where exactly the Rust equivalent lives, or a KAT
against the C++ behavior); the matrix is the gate, per round-5 minor (b).

### 8.1 RPC transport layer (`on_send_raw_tx`, `core_rpc_server.cpp:1116-1215`)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| T1 | Bootstrap-daemon forward | `:1120-1123` | silent proxy | **DEL** — trust-bound violation (§2.2) |
| T2 | Hex parse | `:1146` | `Failed` | **A** (hex decode) |
| T3 | `tx_sanity_check` gate (`do_sanity_checks`) | `:1153` | `Failed`, `sanity_check_failed` | **DEL** — see S1–S3 |
| T4 | tvc→booleans reply mapping | `:1169-1206` | lossy | **DEL** — replaced by §2 contract |
| T5 | Relay dispatch on accept | `:1209-1211` | — | the relay nudge, on an admission only (§4.3) |

### 8.2 Core ingestion (`handle_incoming_tx`, `cryptonote_core.cpp:791-840`; `add_new_tx` `:1075-1085`)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| I1 | Blob size cap (`get_max_tx_size`) | `:799-805` | `too_big` | **A** — constant, `Malformed` |
| I2 | Parse + hash (`parse_and_validate_tx_from_blob`) | `:809-814` | generic `Failed` | **A** — `shekyl-wire` parse + txid; `Malformed` |
| I3 | Weight computation (`get_transaction_weight`) | `:816` | — | **C** ⚠ — Rust weight formula, KAT-pinned against C++ over representative shapes (BP+ clawback arithmetic) |
| I4 | Identity: pool, tier-gated | `:1075-1079` | `OK + not_relayed` (lossy) | **B** — `AlreadyInPool`; snapshot carries `in_pool` (`all`) + `in_pool_broadcast` (`legacy`), and the engine discloses by [`SubmitCaller`](../../rust/shekyl-daemon-rpc/src/submit/engine.rs) tier: owner sees `all` (embargoed self-txs visible, F31), foreign sees only `legacy` (embargo concealed → stem-presence oracle closed; §3.1 identity-category pin) |
| I5 | Identity: chain (`have_tx`) | `:1081-1085` | `OK + not_relayed` (lossy) | **B** — `AlreadyInChain` |

### 8.3 Non-input consensus battery (`ver_non_input_consensus`, `tx_verification_utils.cpp:46-178` — invoked from `add_tx:169`)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| N1 | Blob size ≤ max (Rule 1) | `:63-68` | `too_big` | **A** (= I1, deduplicated) |
| N2 | Version bounds, ==3 at Shekyl HF (Rules 2–3) | `:71-75` | flagless fail | **A** — `shekyl-wire` version gate; `Malformed` |
| N3 | Weight ≤ ½ min block weight (Rule 4) | `:78-84` | `too_big` | **C** ⚠ — weight from I3, limit from snapshot |
| N4 | `check_tx_semantic` (Rule 5) | `:87` | various | rows M1–M8 |
| N5 | `check_tx_outputs` (Rule 6) | `:91` | `invalid_output` | rows O1–O6 |
| N6 | Serve-credit fee-only RCT shape | `:120-139` | `invalid_input` | **A** ⚠ — `shekyl-wire::validate` arm-mixing + fee-only shape; confirm field-for-field parity incl. `verCtSemanticsFeeOnly` |
| N7 | Bond-post RCT shape (`verCtSemanticsBondPost`) | `:140-163` | `invalid_input` | **C** ⚠ — port or bind bond-post semantics check; KAT |
| N8 | BP+ canonical layout + batch semantics (`verCtSemanticsSimple`, Rule 7) | `:170-175`, `:194-239` | `invalid_input` | **C** ⚠ — resolve whether BP+/CT-balance verification is already Rust-backed (shekyl-oxide/shekyl-proofs) or needs binding; KAT either way |

### 8.4 `core::check_tx_semantic` (`cryptonote_core.cpp:842-923`)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| M1 | Non-empty vin | `:845-851` | `invalid_input` | **A** — `shekyl-wire::validate` |
| M2 | Input types supported | `:853-859` | `invalid_input` | **A** — dense-tag parse rejects unknown arms |
| M3 | Outputs valid (`check_outs_valid`) | `:861-867` | `invalid_output` | **A** ⚠ — confirm `shekyl-wire` covers every `check_outs_valid` leg |
| M4 | `outPk` count == vout count (v2+) | `:868-877` | `invalid_output` | **A** — arity check |
| M5 | Money overflow | `:879-885` | `overspend` | **A** — checked arithmetic (`RULE_20_RUST_VS_CPP` §4) |
| M6 | KI uniqueness within tx | `:890-896` | `invalid_input` | **A** — with sortedness (row K2) this is one pass |
| M7 | Ring-members-diff | `:898-904` | `invalid_input` | **DEL** — vestigial: FCMP++ requires empty `key_offsets` (row K1); nothing to compare. Rule-60 deletion recorded here |
| M8 | KI domain (`check_tx_inputs_keyimages_domain`) | `:906-912` | `invalid_input` | **A** ⚠ — thin-port: curve subgroup/domain check against the same rule the C++ applies; pinned vectors |
| M9 | Output types (view tags) | `:914-920` | `invalid_output` | **A** — `shekyl-wire` output-type gate |

### 8.5 `Blockchain::check_tx_outputs` (`blockchain.cpp:3281-3333`)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| O1 | Version ≥ 3 | `:3285-3290` | `invalid_output` | **A** (= N2) |
| O2 | All vout amounts == 0 | `:3293-3298` | `invalid_output` | **A** |
| O3 | RCT type ∈ {Null, FcmpPlusPlusPqc} | `:3300-3306` | `invalid_output` | **A** — with Null-iff-coinbase (row S2 companion) |
| O4 | `unlock_time` < height sentinel | `:3308-3314` | `invalid_output` | **A** — subsumed by P1 (unlock_time == 0) |
| O5 | View tags required | `:3317-3321` | `invalid_output` | **A** (= M9) |
| O6 | Commitment mask non-trivial | `:3325-3330` | `invalid_output` | **C** ⚠ — needs point arithmetic; port or bind `check_commitment_mask_valid`; pinned vectors |

### 8.6 Pool policy (`tx_memory_pool::add_tx`, `tx_pool.cpp:147-379`)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| P0 | `m_timed_out_transactions` gate | `:161-167` | flagless `Failed` (defect 0.2) | **DEL** — D3; set deleted (§9.1) |
| P1 | `unlock_time == 0` | `:204-211` | `nonzero_unlock_time` | **A** — `Malformed` |
| P2 | Fee floor (`get_tx_fee` + `check_fee`) | `:176-192`, `blockchain.cpp:3913-3936` | `fee_too_low` | **C + D re-gate (F34)** — the door's policy step (CEN-M3, `relay_floor_admits` over the relay floor window) runs when the owner takes the offer, over floors read once per tip, and again at admission, because the floor is per-block dynamic (§3.1, the owner's order, item 6). The engine has no fee gate of its own (§3) |
| P3 | `tx.extra` ≤ `MAX_TX_EXTRA_SIZE` | `:194-201` | `tx_extra_too_big` | **A** — `Malformed` |
| P4 | Pool KI spent (relay-category-aware) | `:216-227` | `double_spend` | **B/D** — first-reading fact + the door's step 2 (CEN-I7); the verdict is named only from the second reading (§3.1) |
| P5 | Insert tail (meta, KI index, transient lists, DB) | `:229-366` | — | `Pool::admit_from`, the one admission site (§3.5) — mechanism, not logic |
| P6 | `fcmp_verified` attestation | `:336-345` | — | no attestation flag: an entry is held only with the step-1 pass the owner re-checked (§3.5) |
| P7 | Post-insert `prune()` | `:376` | silent eviction (defect 0.7) | **D** — post-prune membership check → `FeeTooLow` |

### 8.7 Input consensus (`Blockchain::check_tx_inputs`, `blockchain.cpp:3364-3892`, regular FCMP++ spend path)

| # | Check | Site | Legacy signal | Disposition |
| --- | --- | --- | --- | --- |
| K0 | Arm detection (serve-credit / bond-post / regular) | `:3377-3398` | — | **A** — `shekyl-wire::validate` arm-mixing matrix |
| K1 | ≥2 outputs (v2+, non-serve-credit) | `:3400-3408` | `too_few_outputs` | **A** |
| K2 | FCMP++ type mandatory; max inputs; version ==3; sorted-unique KIs | `:3412-3464` | flagless fail | **A** |
| K3 | `txin_to_key` only; **empty `key_offsets`** | `:3505-3515` | flagless fail | **A** (the fact that makes M7/S3 vacuous) |
| K4 | Chain KI spent | `:3517-3522` | `double_spend` | **B/D** (= P4 chain leg) |
| K5 | `pqc_auths` / `pseudoOuts` arity | `:3546-3563` | flagless fail | **A** |
| K6 | Ref block exists (by hash) | `:3736-3743` | flagless fail (defect 0.6) | **B** fact → **C** decision: `ReferenceNotFound` |
| K7 | Ref min-age (5) | `:3745-3754` | flagless fail | **C** — `ReferenceTooRecent` |
| K8 | Ref max-age (100) | `:3756-3765` | flagless fail | **C** — `StaleRoot` |
| K9 | Root at ref height | `:3771` | (input to verify) | **B** fact; **D** re-compare (§3.1) |
| K10 | Tree depth in range | `:3781-3789` | flagless fail | **C** — `StaleRoot` |
| K11 | Proof non-empty; KI/pseudoOut/PQC-leaf flattening | `:3792-3820` | flagless fail | **A**/**C** |
| K12 | `shekyl_fcmp_verify` | `:3838-3850` | flagless fail | **C** — native `shekyl-fcmp` call (same Rust crate, no FFI hop) |
| K13 | PQC hybrid auth + scheme-id consistency | `:3870-3889` | flagless fail | **C** ⚠ — bind `verify_transaction_pqc_auth`'s Rust backend natively; confirm scheme-id rule parity |
| K14 | Bond-post / serve-credit input legs | `:3474-3530`, `:3565-3730` | flagless fail | expanded to §8.7.1 (F36) — the archival arms carry economic/semantic consensus checks that a one-line row was silently compressing |

### 8.7.1 Archival-arm legs (F36 — pinned at source)

*The dispositions below name the engine's phases before the pool's owner;
§8.7.3 maps each archival row onto the door.*

**Completeness pin.** The submit call chain is `on_send_raw_tx` →
`handle_incoming_tx` → `add_new_tx` → `add_tx` → the four enumerated
functions; grep confirms the only archival validation reachable from it is
`check_tx_inputs` → `check_archival_serve_credit_input` (`:3602`) and
`check_archival_bond_post_input` (`:3614`). **There is no bond-specific
submit entry point outside the four functions.** Archival economics are
therefore submit-path, not block-only — the opposite disposition to the one
the matrix's silence implied, which is why these rows exist. (One
hypothesis-correction from the pin: no tier-ladder stake constants exist in
consensus code — the submit-path economic constraint is the **bond-floor
equality**, `bonded_total_atomic == bond_credit == bond_floor(holdings)`
with `ARCHIVAL_BOND_FLOOR_ATOMIC = 750_000_000` const-asserted at
`bond_floor.rs:32-35`, scaling per shard count.)

Bond-post rows (`check_archival_bond_post_input`, `blockchain.cpp:4183-4229`,
called at `:3614`; funding spend inputs run the regular K battery over
`spend_indices`, `:3628-`):

| # | Check | Site | Disposition |
| --- | --- | --- | --- |
| BP1 | Hybrid pubkey length == `PQC_HYBRID_SINGLE_KEY_LEN` | `:4187-4191` | **A** — ⚠ resolved (PR-4b): `shekyl-wire` `BondPost::read`/`validate` pin the exact canonical length, so a `ParsedSubmission` cannot carry a violation; `Malformed` at Phase A |
| BP2 | `p_canonical_id` recomputation from pubkey | `:4193-4205` | **C** — already Rust behind `shekyl_archival_p_canonical_id_from_pubkey` (deleted, `DEL-008`); engine calls natively (`p_canonical_id_from_hybrid_pubkey`); `Malformed` |
| BP3 | Bond record does not already exist (DB) | `:4207-4208`, consumed at `bond_post.rs:73-75` | **B fact + D re-check** — a bond-post block landing during C flips it; conflict → `DoubleSpendConflict` (claim-slot leg) |
| BP4 | Economic battery: post-kind, holdings-shape consistency, credit/debit exclusivity, debit == 0, **bond-floor equality** | `:4212-4226` → `verify_join_market_bond_post`, `bond_post.rs:40-78`; floor per `bond_floor.rs:19-30` | **C** — already Rust (`shekyl-archival-retention`), native call; violations → `Malformed` |
| BP5 | `pqc_auths[i].hybrid_public_key == bond.hybrid_public_key` | `:3620-3626` | **A** — structural cross-field check; `Malformed` |
| BP6 | A JoinMarket's `receipt_sign_pk` parses as a scheme-3 key (`FnDsaHybridPublicKey::from_receipt_sign_pk`) | none: the C++ decoder has no JoinMarket form that carries one (`FN_DSA_HYBRID.md` `FND-20`); the connect-side row is CEN-J28 (`shekyl-chain-rules` `rules/tx_inputs.rs`) | **C** — `verify_credit_arm` calls `FnDsaHybridPublicKey::from_receipt_sign_pk`, the predicate CEN-J28 runs, after BP5 and before the BP3 record fact and `verify_join_market_bond_post`. The key rides on `BondArm::Credit`, so the arm cannot be built without one. A key that does not parse is `Malformed` and never the claim-slot conflict. J14's function does not read the key |

**The BP rows at the door (wired at PR-4b).** The pool's door judges a
JoinMarket bond post in its order (§3.1): step 1 on a proof worker (BP1 and
BP2 as CEN-J11, BP6's key parse as CEN-J28, the signatures, Bp+, and the
**funding-arm K12**, FCMP++ over the `ToKey` subset), then step 2: CEN-J14
(`verify_join_market_bond_post` over the record read, BP3 and BP4), the
holding (CEN-J15) and the identity signature (CEN-J13, BP5)
(`rust/shekyl-chain-rules/src/rules/tx_bond.rs:319-345`). A proof refusal
is answered before the record is read, so it is `Malformed` (§3.3). CEN-J14
stands for both BP3 and BP4: the engine names it `DoubleSpendConflict` when
the second reading holds a record and `Malformed` otherwise (§3.3;
[`POOL_OWNER_STEP0_ROWS.md`](../completed/POOL_OWNER_STEP0_ROWS.md) §8.7.1,
BP3 and BP4 COVERED-AMBIGUOUS). The semantic legs are the **same
`shekyl-archival-retention` functions** block validation calls.

**Non-JoinMarket kinds — Release is now covered; Reinstate is not; and
`HoldingsUpdate` is REJECTED (2026-09-20), so there is nothing left to
cover.** The block path verifies Release and Reinstate today
(`archival_bond_post_kind` dispatch, all Rust-backed); `from_u8(3)` is
`InvalidPostKind`. *(As written: "all three … HoldingsUpdate / Reinstate are
not".)* **Release's reopening criterion (rule 21) fired at
PR-P4** — `build_release_vin` / `AssembleRelease` are the construction leg — and
this section's §8.7.1.1 UB rows discharge it: `SubmitFacts` carries the Release
facts the classification needs, and the door's step 2 runs
`verify_release_bond_post`, the function block validation calls. **Reinstate has no producer** (and
`HoldingsUpdate` no longer has a kind), so its fact set is deliberately *not*
built: a fact bundle with no
submitter is pre-provisioned flexibility (rule 21), and its Phase-D race
classification would be unverifiable guesswork. Phase A refuses it
`Malformed` (loud, logged) under its own reopening criterion — a producer
(§3.1); a kind-3 vin is refused at decode.

#### 8.7.1.1 Release rows (the debit arm; `check_archival_bond_post_input`, the `archival_bond_post_kind::Release` arm)

Release is the **debit** bond-post: it consumes an existing record rather than
creating one, so its fact set is the *inverse* of BP3's and its authorizer is
the record's committed key rather than anything the vin carries. BP1 (pubkey
length) and BP2 (`p_canonical_id` recompute) apply unchanged, as do the
funding-arm K12/K13 legs and the bond CT balance.

**BP5 does not apply, and that is the row this section exists for.** BP5 pins
the bond slot's auth key to the vin's *identity* key — correct on the credit
path (`blockchain.cpp`'s JoinMarket and Reinstate arms), where the post proves
control of `P_canonical_id` and no value leaves. A debit is the opposite case:
the identity key is held by the serving host, so pinning to it would let a host
compromise authorize a collateral drain. UB3 replaces BP5 on this arm.

**Anchors in this table are SYMBOLS, not line numbers.** They were line
numbers, and they rotted: the UB rows pointed at `blockchain.cpp:4890-4948`,
which is the shared prologue and the JoinMarket arm — a reviewer following them
landed on the wrong checks entirely. Re-pinning would not have fixed the class,
only reset its clock: the Release arm sits at `:4911` on the branch that wrote
those numbers and `:4857` on the merge result, because unrelated work in the
same file deleted 49 lines above it. A number that is correct on the branch and
wrong on the tree that actually lands is worse than no number.

The C++ twin lives in `Blockchain::check_archival_bond_post_input`, in the
`archival_bond_post_kind::Release` arm; each row below names a symbol inside it
that `rg` will find. There is deliberately **no CI gate** on these anchors: a
gate that only checks a symbol still exists would pass while the symbol moved
to an unrelated function, which is convention-theater rather than coverage.
The reopening criterion (rule 21) is a row whose symbol becomes ambiguous —
two call sites of the same name in the same function — at which point the row
needs a discriminating argument, not a line number.

| # | Check | Site | Disposition |
| --- | --- | --- | --- |
| UB0 | **Possession pre-gate (submit-only, no consensus twin):** the bond slot's `pqc_auths` signature verifies against the key the slot presents | `verify_debit_slot_possession` | **A′ — runs BEFORE the Phase-B gather**, which is the whole point of it; `Malformed`. Facts-free (auth blob + payload hash), so it is legal ahead of the snapshot. Not a consensus rule: K13 already verifies this slot with every other one, and the block path has no submit surface to protect. See the work-ordering note below |
| UB1 | Vin carries **no** `bond_spend_pk` (§9.11 coupling belt — only JoinMarket carries the debit authorizer; a vin-borne key would be a forgeable self-assertion) | `"vin carries a bond_spend_pk"` belt | **A** — `shekyl-wire` refuses the field on `BondPostKind::Other` at parse, so a `ParsedSubmission` cannot carry a violation; the belt is retained for non-parse callers; `Malformed` |
| UB2 | Bond record **exists** for `p_canonical_id` (the inverse of BP3) **and its `bonded_total_atomic`** — the balance, not just the row | `get_archival_bond_value` (Release arm) | **B facts; the D re-check is on the BALANCE.** Phase B/C requires presence (absent → `Malformed`). Phase D compares the fresh total against the vin's `bond_debit` — gone, zeroed by a competing exit, or raised by a credit → `DoubleSpendConflict`. Presence is *not* the D predicate: the row survives an exit, so a presence-keyed check is inert (see the exit-shape note below) |
| UB3 | Cold authority: the record commits a canonical-length `bond_spend_pk`, **and** the bond slot's `pqc_auths` pubkey equals it | `archival_cold_authority_pin(record, post_kind, bond_debit, auth_pubkey, "Release")` (2026-09-11; was `archival_debit_auth_pin(record, auth_pubkey, "Release")` — same pin, the selector moved into Rust) | **C over a B fact** — native `cold_authority_pin` (`shekyl-archival-retention`), the same composed gate the block path calls over FFI: `requires_cold_authority` (Release is **unconditional** there, which is why this row sits ahead of UB9's debit-term guards) then the pin; both pin arms `Malformed`. A record committing **no** key authorizes nothing — fail closed, never an identity-key fallback |
| UB4 | Per-shard last-served epochs, gathered by the scan `HoldingsKind::last_served_scan()` selects (`HeldShards` / `AllShards`) | `shekyl_archival_last_served_scan` (deleted, `DEL-008`) → `archival_bond_{all_,}last_served_epochs` | **C**, no D re-check (see the Phase-D scope note) — the door's step 2 runs `release_last_served` (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:584`), the function block validation calls; never at the first reading (ruling D, §3.2); see the permissive-direction note |
| UB5 | Whole-record cooldown anchor = the fold of UB4's slice; release cooldown elapsed vs the current settlement epoch | `whole_record_last_served` → `release_cooldown_elapsed` | **C**, no D re-check — native fold; `Malformed`. **Contingent** in both directions: a serve landing during C re-closes the window (see the Phase-D scope note), and a later resubmission of the same bytes can pass once the window reopens |
| UB6 | **RETIRED 2026-12-13 (Rick):** the slash-settlement watermark check. No Release reads the watermark: the L16 pin (`RELEASE_COOLDOWN_EPOCHS > SLASH_GRACE_EPOCHS`, refused by `ArchivalParams::validate` and asserted at compile time) makes every Release UB5 admits connect after the block that folds its anchor epoch, so the check could never refuse (`shekyl-archival-retention` `release_cooldown` module docs). The ID is not reused | — | — |
| UB7 | Interval log not full (`record_bad_interval_count < MAX_BOND_BAD_INTERVALS`) — a full log makes the tx unconnectable, so it is unverifiable | `record.bad_intervals.size()` → `bond_post.rs` | **B fact** — no D re-check: the count only grows, and growth can only keep it full; `Malformed` |
| UB8 | Current settlement epoch = `settlement_epoch_at_height(chain_height)` | `shekyl_archival_settlement_epoch_at_height` (deleted, `DEL-008`) | **C over the existing `chain_height` fact** — no new fact. **The raw `m_db->height()` count is fed to an "at height" helper deliberately**: that is the consensus shape (the same count-into-height posture the ref-age window documents), and the engine mirrors it rather than correcting it |
| UB9 | Economic battery: post-kind, `bond_credit == 0`, floor equality on the post-connect state, full-exit (`bonded_total_atomic == 0`), `bond_debit ==` the record's whole balance, UB5/UB6/UB7 | `shekyl_archival_verify_release_bond_post` (deleted, `DEL-008`) → `verify_release_bond_post` | **C** — already Rust, native call; the identical function the C++ oracle dispatches to, so the two paths cannot diverge semantically |

**Why UB0 exists, and why it is not redundant with UB3.** J16 runs a
per-shard last-served scan in step 2, on the pool owner's thread, the thread
every door waits on (§8.7.3). The size of that
is not a constant: a `HeldShards` record is bounded by the codec cap
(`MAX_HOLDINGS_SHARDS` = 4096 shards, so ≤ 8192 seeks), but a `CompleteTree`
record's all-shards form walks every shard carrying a serve-credit row under
that persona, which tracks the frozen-segment count and so **grows with the
chain**. CompleteTree is the shape an attacker would choose. The C++ gather runs UB3's pin *before* that scan as a work gate,
but that pin compares two **public** values: `bond_spend_pk` rides the
JoinMarket post on the wire, so anyone who syncs the chain can read the
record's committed key, present it, sign with garbage, and buy the scan on
every submit. K13 does refuse the signature — after the scan has run.

UB0 supplies the missing half. The two compose and neither subsumes the other:
UB0 proves possession of the **presented** key, UB3 proves the presented key is
the **record's**. A caller who holds some other key legitimately still buys no
scan (UB3 refuses); a caller presenting the record's public key without its
private half never reaches the gather (UB0 refuses). Only the holder of the
cold `bond_spend_pk` — the party actually entitled to exit — reaches the scan.

It also narrows an oracle: UB0 runs before **any** record read, so submit
latency no longer tells an unauthenticated caller whether a bond record exists.

**The invariant, stated once, because the patches kept missing it.** This
finding arrived three times — key equality, then possession, then replay — and
each revision authenticated something other than the event that triggers the
work. What the gate must hold is:

> **The scan is the LAST thing UB9 needs, so every guard that precedes it
> gates it.** The gather runs the per-shard scan only for an *unknown* txid
> whose record state could still reach UB9's cooldown check.

That is a rule, not a list, and it is deliberately phrased that way: three
earlier revisions each added the one clause the latest finding named, and a
fourth finding then arrived for a case the list did not cover. Reading
`verify_release_bond_post` top-down settles the question — **`release_cooldown_elapsed`
is the only consumer of the scan**, so each guard above it can refuse without
it, and every such guard belongs in front of the gather:

| UB9 guard | Decidable from | Enforced before the scan by |
| --- | --- | --- |
| `RecordMissing` | the record read | J16's no-record arm, which reads nothing further |
| `NothingToRelease` (balance 0) | a cheap record read | `release_pre_cooldown_guards`, in J16 ahead of `release_last_served` (`rust/shekyl-chain-rules/src/rules/tx_bond.rs:502`) |
| `ReleaseCreditNonzero`, `ReleaseHoldingsNotEmpty`, `ReleaseFloorMismatch`, `NotFullRelease` | the **vin alone** | `release_vin_statics`: in the UB0 pre-gate for an RPC caller, and inside the same J16 guard call for every offer |
| `DebitNotFullBalance` | a cheap record read | the same J16 guard call |
| `IntervalLogFull` | a cheap record read | the same J16 guard call |
| `CooldownNotElapsed` | **the scan** | — this is what the scan is *for* |

The vin-only guards are the shared consensus function, not a restatement: the
block path runs the identical checks inside `verify_release_bond_post`, in the
same order. A second copy in the RPC crate is the drift this codebase spends
its gates preventing.

Each clause closes a replay a previous revision left open:

* **Identity — and why the txid alone is not it.** A broadcast Release's bytes
  are public and its signature stays valid forever, so anyone could resubmit
  them; UB0 passes, and the engine's in-pool/in-chain early return happens only
  *after* the gather. The gather is therefore told when the txid is already
  known.

  But the txid is **malleable relative to the signatures**, and that broke the
  first version of this clause. A PQC signing payload is header-only
  (`pqc_header(i)` carries no signature bytes; `all_key_hashes` binds public
  keys), while the txid hashes `PqcAuth::write` *including* signatures. So an
  observer can flip one byte of a **funding** slot's signature, mint a fresh
  txid, and leave the bond slot's signature valid — identity sees an unknown
  transaction, the record is untouched so the state clauses pass, and each
  variant bought the scan. A pre-gate that verified only the bond slot could
  not see it. **UB0 therefore verifies every `pqc_auths` slot**, which is what
  makes "unknown txid" trustworthy: a txid is only reachable by a party who can
  produce every signature under it. The cost is that an honest debit verifies
  its slots twice, here and at K13; that is bounded by the input count against
  a transaction about to run an FCMP++ membership proof.

  The identity condition itself is
  `in_chain || in_pool_broadcast`, **not** `in_pool`: an embargoed tx is
  in-pool but not broadcast, and a foreign caller is shown only
  `in_pool_broadcast` (§3.1), so it does *not* early-return and genuinely needs
  the scan.
* **State — an exited record.** This is the cheapest replay of the family,
  because its attacker has nothing left to lose. An exit *preserves the row*
  with a zero balance and an intact `bond_spend_pk`, so identity never fires
  (each forged txid is new) and the pin still passes; a zero `bond_debit`
  "matches" a zero balance, so the debit clause passed too. UB9 refuses it as
  `NothingToRelease` whatever the scan returns. Note the exit does **not** prune
  the record's serve-credit rows, so the scan it was buying is still the full
  chain-growing one.
* **State — a moved balance.** A broadcast Release invalidated by later state motion — a slash, a
  competing exit — is neither in-pool nor in-chain, so the identity clause
  never fires for it, and the exited row keeps its `bond_spend_pk`, so UB3
  still passes. `bond_debit` is fixed in the signed bytes and UB9 requires it
  to equal the whole balance, so a mismatch cannot verify whatever the scan
  returns.

What remains, and is accepted: the **first** submission of a genuinely valid,
unknown Release scans once. That is the floor — the work the fact set exists to
do — and it costs the caller a cold-key signature over bytes that bind the
current balance.


**The exit does not remove the row, so UB2 is not BP3 with the sign flipped.**
BP3 wants *absence*, and a record appearing during Phase C is a claim-slot
conflict. The debit arm cannot simply invert that, because
`apply_archival_release` performs a **whole-record write**: the exited persona
keeps its row with `bonded_total_atomic == 0`, empty holdings and the closing
interval, and `get_archival_bond_hybrid_pubkey` still reports it **present**
(the v4 claimed set and `first_paying_emission_height` have to survive the
release — F-S1). A competing Release moves the **balance**, never the row, so a
Phase-D re-check keyed on presence could never observe the exit it exists to
catch.

UB2 therefore carries two facts and re-checks the second. At Phase B/C a record
**never present** is a submitter error (`Malformed` — these bytes can never
connect). At Phase D the test is the record's balance against the submitted
vin's own `bond_debit`, which the Phase-C battery required it to equal: gone,
or zeroed by a competing exit — either leaves the full-exit equality
unsatisfiable for these bytes, so each classifies `DoubleSpendConflict`. Keying
on the balance rather than on "exited" also catches a credit-side direction
for free, should one ever exist. *(As written this listed a third case — "or
**raised** by a `Reinstate` / `HoldingsUpdate`-add that connected during
Phase C". Neither can raise a balance now: `HoldingsUpdate` is REJECTED
2026-09-20 and `Reinstate` is zero-money by consensus (`post == current`,
`BondTerm::Unmoved`, PR #808). The balance key is unchanged; the case it
would have caught is unreachable.)*

The time asymmetry survives — one fact, two verdicts by observation time, the
`reference` field's shape (`ReferenceNotFound` at C vs `StaleRoot` at a D
re-check). It is the *balance* that carries it, not presence. (An earlier
revision said "present at B and gone at D". The row does not go away, and a
check written to that description is inert.)

**Why UB4's scan is chosen in one place (the permissive direction).** The
kind→scan decision is Rust's (`HoldingsKind::last_served_scan`, exhaustive on
the enum) because gather sites that each branch on `is_complete_tree()` drift
apart, and the failure a drifted site introduces is silent and
**permissive**: a `CompleteTree` record gathered with the held-shards accessor
yields an empty slice, which folds to "never served", which makes the release
cooldown *elapse* for a record that has been serving. The pool's door has no
gather site of its own: its step 2 calls `release_last_served`
(`rust/shekyl-chain-rules/src/rules/tx_bond.rs:584`), the function block
validation calls, so the scan is chosen in one place for both paths.

**Phase-D scope: the terminal fact only, and why the rest do not need it.**
The commit re-check re-gathers the POD, not the bundle — so UB2 is re-checked
(its two facts both ride the POD: presence in
`bond_record_probed`/`bond_record_exists`, and the balance in the appended
`bond_record_bonded_total`, both filled from the reparsed blob) and UB4–UB7
are not. The balance is the predicate; presence only distinguishes "no row"
from "row with nothing bonded". That is a
scope decision, not an omission, and it rests on which direction each fact can
move during Phase C:

- **UB2 is terminal on REMEDY, not on impossibility.** A balance that no
  longer equals this vin's `bond_debit` means the slot moved under it — a
  competing exit zeroed it, or a credit raised it. The verdict is
  `DoubleSpendConflict`, which this codebase defines as *rebuild*, and rebuild
  is right: the debit is fixed at build time, so these bytes encode a stale
  balance and the wallet must construct a new Release against the current one.
  "Retryable" here means *resubmit these same bytes later*, which is precisely
  the wrong instruction.

  An earlier revision justified the verdict by asserting no resubmission of
  these bytes could ever succeed. **That was false**, and the correction is
  worth keeping visible: a partial slash lowers the balance by one `FLOOR`, and
  a later `Reinstate` credits the same `FLOOR` back while closing the interval, so
  the balance can return to exactly the value these bytes bind. No sub-case is
  provably permanent — a fresh `JoinMarket` can even re-create an exited row at
  a floor equal to the old debit. What bounds the hazard is not impossibility
  but two other facts: the bytes expire with `FCMP_REFERENCE_BLOCK_MAX_AGE`, so
  a replay must land inside that window; and the only holder of the bytes is
  the wallet that built them, because a rejected submission is never relayed.
  That second fact is load-bearing, which is why the wallet's **end-date
  release** (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q3) is a *security* item and
  not just hygiene: it is what removes the retained copy. The row's continued presence is not
  evidence against terminality; the exit preserves it.
- **UB4/UB5/UB7 are contingent, and a stale pass costs pool space, not
  safety.** A serve landing during Phase C re-arms the cooldown; an interval
  appended during Phase C can fill the log. Either way the block path refuses
  the transaction at connect, so admitting it to the pool cannot put an
  unauthorized debit on the chain. Re-marshaling the whole bundle under the
  commit lock to reject a few seconds earlier would lengthen the write-side
  lock scope for no consensus gain — the same pool-level scope-honesty posture
  §8.7.2 row E13 takes.

Reopening criterion (rule 21): a measured pool-occupancy problem from
cooldown-raced Releases, or a commit path that already re-marshals archival
bundles for another arm — at which point the bundle rides along for free.

**One lock scope, whole bundle.** The record value and the UB4 slice are read
under the *same* pool→blockchain lock scope as the rest of `SubmitFacts` — a
record from before a block paired with a slice from after it describes a state
the chain never occupied.

At Phase D the same rule applies to what *is* re-gathered — the POD, per the
scope note above — and the fields the commit does not re-read are simply
absent from `Raced(fresh)`, not carried over stale. Merging a fresh POD with a
Phase-B bundle would reintroduce exactly the composite figure this paragraph
forbids, one phase later. (An earlier revision of this paragraph said the
Phase-D leg re-gathers the *entire* bundle. It does not, and that reading
would have made UB4–UB7 look race-rechecked when the scope note above records
that they deliberately are not.)

Serve-credit rows (`check_archival_serve_credit_input`,
`blockchain.cpp:4231-4379`, called at `:3602`):

| # | Check | Site | Disposition |
| --- | --- | --- | --- |
| SC1 | Path layer / branch-scalar bounds | `:4236-4257` | **A** ⚠ — confirm `shekyl-wire` per-arm bounds parity; `Malformed` |
| SC2 | No duplicate serve-credit for (P, shard, E) (DB bit) | `:4259-4263` | **B fact + D re-check** — a block during C can claim it; conflict → `DoubleSpendConflict` (claim-slot leg) |
| SC3 | Bond record present, stored pubkey fetched (DB) | `:4265-4270` | **B fact + D re-check** |
| SC4 | Settlement epoch ≥ join epoch + 1 | `:4272-4279` → `serve_credit_epoch_ok` | **C** — arithmetic over the B-fact join epoch; already Rust; `Malformed` |
| SC5 | `good_through(P, E)` interval semantics (DB) | `:4281-4286` | **B fact + D re-check** — debits during C can flip it |
| SC6 | Credit deadline `current_height ≤ H_close` | `:4288-4295` | **C** over snapshot height + **D re-check** (height moves during C); past-deadline → `Malformed` (permanent for these bytes) |
| SC7 | Seal hash at H_seal; H_fire derivation; shard-in-holdings at H_fire; registry segment; leaf-layer scalars | `:4297-4341` | **B facts** (historical state; deep-reorg drift is block-validation-backstopped) → **C** decision |
| SC8 | Serve-credit vin verification over wire bytes + ctx (incl. vin wire-tag pin) | `:4343-4376` → `shekyl_archival_verify_serve_credit_vin` (deleted, `DEL-008`) | **C** — already Rust, native call; the wire-tag check folds into Phase A's parse (`shekyl-wire` owns the dense tag); `Malformed` |

Classification rule for archival premise failures: **state conflicts**
(BP3, SC2 — someone else consumed the claim slot) → `DoubleSpendConflict`;
**window/deadline/shape failures** → `Malformed`. If the archival wallet
(SP-T4a) later needs a finer-grained cause, it lands as an additive
`RejectCause` variant per the §2.3 schema-evolution rule — old wallets
degrade to `Unrecognized` → release, which is safe for both legs.

Scope honesty: **pool-level dedup of two concurrently pool-resident
archival claims is not attempted** — two bond-posts for the same P (with
disjoint funding inputs) can coexist in the pool, exactly as they can
today on the P2P path (the DB record is written at block-connect, not
pool-insert); block validation arbitrates, and the loser strands until the
F22 leg-1 sweep evicts it. Parity preserved, no regression, recorded so
nobody files it as a hole later.

### 8.7.2 Emission-arm legs (PR-4b completion — pinned at source 2026-07-19)

The §8.7.1 matrix (F36) predates the C-1 emission arm; these rows extend it
with the same discipline. Sources: `ver_non_input_consensus`'s emission
branch (`tx_verification_utils.cpp`, `verCtSemanticsEmission` →
`ct_semantics.cpp` at `ac3836de90` (lines 348–370)) and `check_tx_inputs`' `is_archival_emission_tx`
branch (`blockchain.cpp:3801-4110`). The semantic battery is already Rust
(`shekyl-archival-retention::emission_verify` — the witness-minting
`emission_vin_verify_claims` / `_backing` / `_auth` + the assembling
`emission_vin_verify`), reached by the C++ oracle through
`shekyl_emission_vin_verify`; the engine calls the minters natively.

| # | Check | Site | Disposition |
| --- | --- | --- | --- |
| EV1 | `pqc_auths == vin` count; `pseudoOuts == ToKey subset`; `outPk == vout` | `tx_verification_utils.cpp` emission branch; `blockchain.cpp:3893` | **A** — `shekyl-wire` `validate()` couplings (every shape) |
| EV2 | Loud vout amount sum does not overflow | same branch → `shekyl_checked_sum_amounts` | **A** — wire `check_money_overflow` parity sum |
| EV3 | One loud vout, so `total_reward > 0`; two outputs, two spends (SL-D13, `CEN-H22`) | same branch | **A** — engine static (Phase A, emission kind) |
| EV4 | CT semantics: canonical Bp+ layout; balance `Σ pseudoOuts + total_reward = Σ out_masks + fee` (mint rides the debit slot); Bp+ verify | `verCtSemanticsEmission` → `verArchivalCtBalanceAndRange` | **C** — native `verify_bond_post_ct_balance` with `BondTerm::Debit(total_reward)` + the shared Bp+ leg |
| E1 | Vin `canonical_bytes` parse → (`P_canonical_id`, claimed epochs, `1..=MAX`) | `blockchain.cpp:3812` → `shekyl_archival_emission_vin_extract` (deleted, `DEL-008`) | **C** — native `emission_wire` decode; Phase A pre-parses for the probe key (parse failure → `Malformed`) |
| E2 | Emission slot's `pqc_auths` pubkey derives the vin's `P_canonical_id` | `:3830-3845` | **A** — structural cross-field (BP2/BP5 analogue, same canonical-id function); `Malformed` |
| E3 | Reference block exists + age window — the backing proof and the spends verify against this root | `:3865-3886` | engine Phase C — Emission joins the spending-shape reference arm (`ReferenceNotFound` / `ReferenceTooRecent` / `StaleRoot`) |
| E4 | `curve_trees_tree_depth ∈ [1, current]` | `:3890` | engine Phase C (row-K10 shape) → `StaleRoot` |
| E5 | Signable hash = prefix hash **with the emission vin removed** (F-C1c) | `:3907-3919` | **C** — native recompute over the parsed wire tx; feeds E10 |
| E6 | Claimant bond record facts: present, `join_settlement_epoch`, holdings kind + held shards, `claimed_settlement_epochs` | `:3922-3924` | **B fact + D re-check** — a record consumed/extended during C is a claim-slot race: vin-epoch ∩ record-claimed ≠ ∅ **or** record gone → `DoubleSpendConflict`; the commit re-derives (P, epochs) from the reparsed blob, so no expected-state input is needed |
| E7 | Per-claimed-epoch as-of-E snapshots: frozen budget row present; close height; `Σwork`; bonds/shards/credit-pair rows; claimant bond idx | `:3926-3960` → `gather_archival_emission_epoch_snapshot` | **B facts** — the large marshal (`shekyl_archival_emission_epoch_snapshot` POD rows, C++-owned handle freed after copy). Frozen-at-close ⇒ **no D re-check** (deep-reorg drift is block-validation-backstopped, the SC7 posture). Absent budget row → `Malformed` (the builder only claims finalized epochs — `EpochSkip::NotFinalized` is its own predicate — so an unclosed-epoch submit is a builder defect, not a retry) |
| E8 | Claims battery (steps 1–5: window, join bound, per-vin + record dedup, share recompute, reward arithmetic vs budget + `vout_reward_sum`) | `shekyl_emission_vin_verify` step 1–5 | **C** — native `emission_vin_verify_claims`; violations → `Malformed`, record-dedup overlap → `DoubleSpendConflict` (E6's classification) |
| E9 | Membership-only backing proof vs the reference root | same call, step 6 | **C** — native `emission_vin_verify_backing`; `Malformed` (root drift classes → `StaleRoot` via the shared error mapping) |
| E10 | Dual hybrid auths — Auth-B (backing key, leaf-bound) + Auth-P (claim key) over the reward-commit set + E5's signable hash | same call, step 8 | **C** — native `emission_vin_verify_auth`; `Malformed` |
| E11 | FCMP++ over the `ToKey` subset, the claim's two spends (`MARKET_STAKE_ENTRY.md` SL-D13) | `:4046-4108` | **C** — the shared funding-subset K12 leg (bond-arm shape). The claim is spending-shaped in Phase A: an empty proof refuses there, and `CEN-H22` refuses any count but two, so the old zero-spend form (the fee out of the mint, no spends) is refused |
| E12 | Whole-tx PQC auth battery (every slot, emission slot included) | `verify_transaction_pqc_auth` | **C** — shared `verify_pqc_auths` (K13) |
| E13 | Block-level per-(P, E) cross-tx dedup | `emission_block_claims_unique` (block path); `fill_block_template` dedup | **out of submit scope** — same pool-level scope-honesty posture as §8.7.1's bond note; block validation arbitrates |

**Fee floor:** no SP-T4a analogue. An emission claim carries a real,
weight-priced fee, paid out of the mint (`MARKET_STAKE_ENTRY.md` SL-D13;
the balance closes through the debit slot), so the engine's standard
`fee_meets_floor` arithmetic applies unchanged.

**Classification rule** (extends §8.7.1's): state conflicts — E6's
consumed/extended claim slot — → `DoubleSpendConflict`; every
window/shape/proof failure → `Malformed`; snapshot-root drift classes →
`StaleRoot` exactly as the spend arm maps them.

### 8.7.3 The archival rows against the pool's door (re-checked 2026-11-30, #1581)

§8.7.1, §8.7.1.1 and §8.7.2 were written for the engine before the pool's
owner, and their dispositions name its phases. The rows stand; where each is
judged now is below. **The phases map onto the owner's order (§3.1) one to
one:** Phase A is the engine's parse and pre-gate, unchanged. Phase B is the
first reading, keyed lookups only. Phase C is the door: step 1 on a proof
worker (`tx_form`'s H rows, the signatures I17/I18 = K13, the proofs I15/J26/J27
= K12), step 2 (`tx_against`, the J rows among it), step 3 (the policy).
Phase D is the second reading's moved premises (`moved`, §3.1 items 1 to 4),
read on the owner's thread from the snapshot step 2 read.

**No lock crosses, and one snapshot answers.** The "one lock scope, whole
bundle" rule holds as one read snapshot: the owner judges step 2 and gathers
the second reading from the same `ReadSnapshot` (`apply`,
`rust/shekyl-mempool/src/owner/core.rs`). The bundle is no longer a fact:
J16 reads the record, the last-served slice and the watermark itself, inside
step 2. The facts carry only what classification needs: UB2's presence and
balance (`bond_record_exists`, `bond_record_bonded_total`) and E6's
`emission_claim_conflict`.

**The work order, and the finding.** The scan's guards ran in the deleted
shim's gather (`release_pre_cooldown_guards` before its skip clause). At the
door J16 ran `release_last_served` whenever a record existed and the J13 pin
passed, ahead of the record-keyed guards, so a broadcast Release replayed
against an exited record, a moved balance or a full log bought the scan with
genuine signatures. J16 now runs the same guard call first; every guard in it
refuses as J16 either way, so no verdict moved (#1581,
`j16_a_release_its_record_already_refuses_buys_no_scan`). The Step 0 row table
had flagged it (UB0, "ordering has no full twin"). The identity clause holds
by the order: a duplicate the caller may know is answered before the proofs.
A duplicate held unshown, offered by a caller who may not know it, walks step
2, the scan included: that is F41's equal work (§3.1), not a replay.

| Row | Judged now | Wire cause |
| --- | --- | --- |
| UB0 | The engine's pre-gate, before the offer (`verify_debit_slot_possession`, `shekyl-daemon-rpc/src/submit/possession.rs:68`): an RPC caller who cannot sign every slot reaches no proof and no scan. A peer's Release meets the same signatures at I18 in step 1, before step 2 reads a record | `Malformed` |
| UB1 | The wire parse (`BondPostKind::Other` carries no `bond_spend_pk`) | `Malformed` |
| UB2 | J16: `RecordMissing`, `DebitNotFullBalance`. At the second reading a balance that stood at the first and does not now is `DoubleSpendConflict` (`moved` 3b); one that never stood is J16's own cause | `Malformed`, or `DoubleSpendConflict` when it moved |
| UB3 | J13 (`cold_authority_pin`), before J16 | `Malformed` |
| UB4 | J16's `release_last_served`, after the guards | via UB5 |
| UB5 | J16 (`CooldownNotElapsed`) | `Malformed` |
| UB6 | **RETIRED 2026-12-13 (Rick):** J16 reads no slash watermark; the L16 pin makes UB5 the settlement guarantee (the UB6 row above) | — |
| UB7 | J16 (`IntervalLogFull`), before the scan | `Malformed` |
| UB8 | J16: the rule set's schedule at the connecting height, which is the C++'s block count | (operand) |
| UB9 | J16 (`verify_release_bond_post`) | `Malformed` |
| EV1, EV2 | The wire parse | `Malformed` |
| EV3 | The engine's static (Phase A) | `Malformed` |
| EV4 | H22 in step 1 (`archival_balance`, J24's reward total as the debit) | `Malformed` |
| E1 | J19 in step 1 (parse and exact length); `validate()` surfaces at J25 | `Malformed` |
| E2 | J20 in step 1 (derived ids equal) | `Malformed` |
| E3, E4 | J21, the reference context | the reference's cause (§3.1 item 4) |
| E5 | J22's signable hash, consumed by J25 | (operand) |
| E6 | J25. At the second reading a claimed epoch or a gone record is `DoubleSpendConflict` (`moved` 3c; `chain_row` J25 with the conflict) | `DoubleSpendConflict` |
| E7 | J23 (no budget or no `Σwork`); an expired epoch is J25 | `ConsensusRule("CEN-J23")`, terminal as `Malformed` is (§2.5): J23 is not one of the rows `chain_row` splits, where E7's text says `Malformed` |
| E8, E9, E10 | J25 (claims, backing proof, both auths) | `Malformed`; a record-dedup overlap is E6's |
| E11 | J26 over the two spends; Phase A's empty-proof static, and H22's count in step 1 | `Malformed`, or the reference's cause |
| E12 | I17/I18 in step 1 | `Malformed` |
| E13 | Out of submit scope: block-level G9, and one claim per `(P, E)` at template selection | — |

### 8.8 `tx_sanity_check` (`tx_sanity_check.cpp:42-102`) — F29

| # | Check | Site | Disposition |
| --- | --- | --- | --- |
| S1 | Parse (duplicate of I2) | `:46-50` | **DEL** — strictly weaker duplicate; Rust parse is the gate |
| S2 | **Coinbase-submit reject** (`is_coinbase`) | `:52-56` | **A** — explicit engine rule (the live residue; hypothesis pending this matrix's freeze per minor b) |
| S3 | Decoy-median heuristics | `:57-101` | **DEL** — **vacuous, verified**: they operate on `key_offsets`, which FCMP++ requires empty (row K3), so `n_indices == 0` and the function early-returns `true` at `:78-82`. Not merely obsolete — dead at runtime today. Rule-60 deletion, reason recorded |

**Freeze rule:** rows marked ⚠ (I3, N3, N6, N7, N8, M3, M8, O6, K13, and
§8.7.1's SC1 — BP1 resolved at PR-4b, wire-covered) must be resolved —
Rust location named or port completed, with KAT/pinned vectors — before
the §2 contract freezes and PR-2's crate version is declared stable. The
archival economic/semantic legs (BP2–BP4, SC4, SC8) are already Rust with
named sources and carry no ⚠; the bond-post native-call binding landed at
PR-4b (the closure note above); the serve-credit binding remains gated on
SP-T4a. Everything else is verified as of this document.

---

## 9. Deletion enumeration (grep-derived)

Per [`60-no-monero-legacy.mdc`](../../.cursor/rules/60-no-monero-legacy.mdc)
and [`15-deletion-and-debt.mdc`](../../.cursor/rules/15-deletion-and-debt.mdc).
Grep evidence gathered at design time; PR-5 re-runs the greps as its
completeness check.

### 9.1 `m_timed_out_transactions` (D3)

| Site | What |
| --- | --- |
| `src/cryptonote_core/tx_pool.h` | member declaration |
| `src/cryptonote_core/tx_pool.cpp` | resubmit gate (defect 0.2) |
| `src/cryptonote_core/tx_pool.cpp` | insert on stuck-sweep |

Re-verified at round 6 (minor c): the grep returns **exactly these three
sites** — no stats getters, serialization, or RPC readers exist. The member
deletes clean. PR-5's re-grep remains the backstop.

### 9.2 `tx_sanity_check` (F29 / §8.8)

| Site | What |
| --- | --- |
| `src/cryptonote_core/tx_sanity_check.{h,cpp}` | both overloads |
| `src/cryptonote_core/CMakeLists.txt:34` | build entry |
| `src/rpc/core_rpc_server.cpp`, `:1153` | include + only production call |
| `src/wallet/wallet2.cpp:55` | **dead include** (no call site) — drops with the include sweep |

### 9.3 Legacy submit endpoint

| Site | What | Disposition |
| --- | --- | --- |
| `src/rpc/core_rpc_server.cpp` | `on_send_raw_tx` | delete (PR-5) |
| `src/rpc/core_rpc_server.h`, `:199` | route maps + declaration | delete |
| `src/rpc/core_rpc_server_commands_defs.h` | `COMMAND_RPC_SEND_RAW_TX` epee defs | delete |
| `src/rpc/core_rpc_ffi.cpp` | `DJSON` legacy-route dispatch entries | delete |
| `rust/shekyl-daemon-rpc/src/server.rs:94-99`, `handlers/json.rs:70` | axum proxy routes for the legacy endpoint | replaced by the native typed route (PR-3); deleted PR-5 |
| `rust/shekyl-rpc-client/src/lib.rs:191-`, `:488-522` | `TxRelayResponse` + string-keyed `publish_transaction` | replaced by typed verdict (PR-4) |
| `src/wallet/wallet2.cpp:196`, `:7681-7690` | legacy C++ wallet caller (`get_text_reason`, `commit_tx`) | ports to the new endpoint as a minimal epee marshaling shim (transport-only per `RULE_20_RUST_VS_CPP`); its richer error text comes from the verdict cause |
| `tests/trezor/daemon.{h,cpp}:59-66`, `:36-38` | mock RPC daemon for trezor tests | follows wallet2's port |
| `utils/python-rpc/framework/daemon.py:92-100` | functional-test framework | gains `submit_transaction`; legacy helper deleted with the route |
| Docs: `docs/DAEMON_RPC_RUST.md:46`, `docs/SHEKYLD_PREREQUISITES.md` §5, `docs/FOLLOWUPS.md:6128,:6261-6301`, `docs/design/PHASE_2A_SEND_PATH.md`, `rust/shekyl-engine-core/.../traits/daemon.rs:125-141`, `transaction_submitter.rs:36-43` | stale contract descriptions | PR-6 sweep (rule 91) |

### 9.4 Explicitly kept

- **`tx_verification_context`** — the P2P ingestion contract
  (`handle_incoming_txs`, protocol handler, `relay_method` machinery) is
  untouched by this series. `tvc` stops being a wallet-facing surface and
  remains an internal P2P one.
- The **P2P `add_tx` path** including its own `ver_non_input_consensus` +
  `check_tx_inputs` verification — unchanged (§3.5).
- **Dandelion++ / levin relay machinery** — reached through the relay nudge (§4.3), not
  modified (§5.2).
- **`on_relay_tx`** (`core_rpc_server.cpp:3047-3096`) — kept, with its
  nature named: it is **relay-only, not a second submit entry** (requires
  the tx already pool-resident; unrestricted-RPC-gated,
  `core_rpc_server.h:179`). It *is* an operator-demand origin
  re-announcement pulse — the exact signal F31 keeps off the wallet path —
  which is acceptable for operator/debug tooling behind the unrestricted
  gate and must not grow a wallet-facing consumer.

**Second-entry-point sweep (round-6 minor c), grep-derived:** no ZMQ or
alternative submit surface mirrors `on_send_raw_tx` — `src/rpc/` contains
only the epee HTTP server, the `core_rpc_ffi` axum dispatch (whose
legacy-route entries are enumerated in §9.3), and the handler/args
plumbing; a repo-wide grep for `SendRawTx|send_raw_tx` matches only the
§9.3 sites plus the wallet-RPC caller that ports with wallet2. The
enumeration above is the complete submit surface.

---

## 10. Test obligations

1. **Wire contract (PR-2, `shekyl-rpc-types`):** serde round-trips for every
   variant; skew test A (unknown `cause` → `Unrecognized`); skew test B
   (unknown verdict tag → error/`Err` arm); skew test C (unknown fields
   inside known variants accepted); frozen-hex txid KAT (a fixed tx blob's
   txid pinned as hex — build-time proof that `shekyl-wire`'s txid equals
   the vectors captured from the C++ daemon, §3.4). *F40
   amendment (landed 2026-07-05, #254):* the `AlreadyInChain` frozen
   JSON fixture gains `height`; skew test D — a field-less
   `already_in_chain` deserializes to the `Err` arm (the §2.3
   required-field asymmetry, pinned so the post-genesis
   optional-with-default rule has a test to flip). Wallet-side, the R1
   pin landed with the same PR (the request path releases nothing —
   `submit_already_in_chain_at_or_below_synced_requests_rescan_never_releases`).
   *R2 breaker landed 2026-07-05 (`feat/submit-lifecycle-driver`):* the
   §5.3 driving actor executes the re-scans, and the R2 test — N
   consecutive fruitless daemon-directed re-scans trip the breaker to
   operator alarm, never releasing — landed as
   `submit_lifecycle::tests::r2_breaker_trips_after_threshold_never_releases`,
   with the fruitless-soundness guard pinned by
   `above_synced_never_fruitless_until_scanned` and
   `missing_ledger_hash_defers_without_counting`, and the divergence path
   by `divergent_hash_never_counts_or_releases`.
2. **Race suite (pure Rust, `rust/shekyl-daemon-rpc/tests/submit_engine.rs`):**
   the door's answer scripted with the facts at the two readings, through
   `classify` and a scripted `OfferDoor` — (i) the transaction is mined
   between the readings → `AlreadyInChain`
   (`raced_in_chain_wins_over_every_other_premise`); (ii) a competing spend
   lands → `DoubleSpendConflict`
   (`a_public_conflict_under_a_chain_row_is_told_to_every_caller`); (iii) a
   reorg orphans the reference → `StaleRoot`
   (`a_reference_that_moved_between_the_readings_is_a_stale_root`,
   `an_unknown_reference_is_unknown_and_a_vanished_one_is_stale`); (iv) the
   pool fills → `PoolFull` → `FeeTooLow`
   (`a_full_pool_is_fee_too_low_and_never_nudged`); (v) **the fee floor
   rises with the pool *not* full** (F34) → the door's policy refusal at
   admission → `FeeTooLow` with the reference in window, its cause
   otherwise, pinned at `classify`
   (`a_fee_refusal_with_nothing_moved_is_fee_too_low`,
   `the_age_window_splits_a_fee_refusal_at_its_edges`); (vi) multiple
   premises move at once (reorg + competing spend) → classification is
   most-terminal-first → `DoubleSpendConflict`, never `StaleRoot` (round-6
   minor a; `raced_key_image_conflict_beats_stale_root`). The foreign tier
   over the pool's owner and the production proofs is
   `rust/shekyl-chain-ingest/src/pool_submit_tests.rs`.
3. **Production-judge oracle (`rust/shekyl-daemon-rpc/tests/submit_verifier.rs`):**
   the pool's door over a real consensus-valid FCMP++ spend built through
   the production stack; every negative case is a single-field mutation of
   that spend, its refusal named through `classify`; the Release pre-gate
   cases assert that no offer reaches the pool (§3.1).
4. **Embargo arming (PR-3):** engine-admitted tx dispatched over a public
   zone ends in `dandelionpp_stem` state with a *future*
   `last_relayed_time`; forcing expiry routes it into the origin-fluff path
   via the periodic loop. Pool-level test, no real networking.
5. **F22 legs (PR-3):** leg 1 — a pool tx whose ref crosses max-age is
   evicted by the sweep; leg 2 — a `fcmp_verified` tx with a stale ref is
   excluded from the template (and the re-check is exercised on the
   canonicality arm via a simulated reorg).
6. **Fuzz (PR-3):** `cargo fuzz` target over Phase A (parse + validate +
   txid on arbitrary bytes).
7. **Functional (PR-3/PR-4):** regtest coverage of every verdict variant
   reachable end-to-end, via the python-rpc framework's new
   `submit_transaction`.
8. **Wallet projection (PR-4):** per-cause disposition table driven by a
   mock daemon returning each verdict; `Malformed` one-shot loop-breaker;
   **`FeeTooLow` bounded retry** (F37: second consecutive `FeeTooLow` on
   the rebuilt tx → alarm, no third build); watchdog escape-ladder ordering
   (resubmit precedes alarm precedes rebuild; rebuild never fires without
   the alarm rung) and **presence branching** (round-6 minor b, restated
   2026-11-06 on the daemon's relay state: the status probe runs below
   the ceiling, held-overdue and untracked alarm on the tick they are
   seen, published-unmined is measured from the first observation of
   publication, absent re-offers and is asked again, in-chain waits
   until the proof-life ceiling). Awaiting-confirmation invariant
   (F14, §2.6): **restart mid-await → outputs still excluded from
   selection** (persistence leg); **evicted-never-confirmed → outputs
   released after a terminal probe**, via verdict where reachable and via
   observed-absence otherwise (confirmed-absent leg); confirmed-present →
   refresh clears to spent-final. *Watchdog-execution remainder landed
   2026-07-05 (`feat/submit-lifecycle-driver`), driven through the §5.3
   `SubmitLifecycleDriver` over a hermetic `StubHost`/`StubDaemon`, and
   the presence names moved with the relay-state ladder:*
   escape-ladder ordering (`probe_precedes_the_held_overdue_alarm`,
   `held_overdue_alarms_once_and_does_not_probe_again`), presence branching
   (`absent_reoffer_is_held_and_asked_again`,
   `published_lookback_runs_from_the_first_observation`,
   `in_chain_waits_until_the_proof_life_ceiling`), confirmed-absent release
   (`terminal_probe_releases_confirmed_absent`), retryable-rejection alarm
   (`retryable_rejection_alarms_needs_rebuild`), a held row with no bytes
   (`missing_bytes_degrade_probe_to_alarm`), a send from an earlier
   session alarming instead of resending
   (`a_send_from_an_earlier_session_alarms_instead_of_resending`,
   `a_resend_returns_the_send_to_the_automatic_rung`), health gating
   (`peerless_daemon_alarms_without_probing`, `syncing_daemon_still_probes`,
   `published_unmined_waits_while_unsynced`,
   `health_failure_makes_no_decision`), and saved-bytes pruning
   (`held_bytes_pruned_on_confirmation`). The A19 durability gates run a
   real wallet server against a real daemon: killed after an accept
   (`a_send_survives_a_kill_after_its_accept`), stopped by each signal
   (`each_stop_signal_closes_the_wallet`), refused a write
   (`a_send_that_cannot_be_saved_is_not_sent`); the crash between the
   dispatch save and the send is
   `a_crash_between_the_dispatch_save_and_the_send_reopens_held`.
9. **Conceal constant-work (F41), one obligation per enforcement layer
   (§3.1):
   (a) step-1 count on the proof workers** — a foreign caller's submit of
   bytes this node holds unpublished (the concealed path) and a foreign
   caller's submit of fresh never-seen bytes of the same shape run the same
   number of step-1 runs, counted where they run, on the workers
   (`spawn_counting`, `rust/shekyl-mempool/src/owner/core.rs:437`;
   `a_foreign_caller_is_told_nothing_the_stem_phase_holds`,
   `rust/shekyl-chain-ingest/src/pool_submit_tests.rs:360`), not by wall
   clock (deterministic red the day a fast path lands on the concealed
   path; a wall-clock test is flaky and gets muted). This guards the
   residual inside the proofs only and is **necessary, not sufficient** — it
   does not see a cache that keeps the count while leaking through another
   observable; that seam is documented at the §3.1 enforcement table.
   **(b) transport no-memoization** — two consecutive foreign-caller
   submits of the same concealed bytes both **reach the engine**
   (engine-entry counting), pinning the named assumption that no
   transport/RPC-framework response cache sits above the engine. A correct
   engine under a memoizing transport would reopen the oracle; this test is
   what makes that configuration red.
   **(c) one rule after the proofs, and its seal** — an offer from a
   caller who may not know is judged against what it may know, and an
   unshown entry is no duplicate to it
   (`an_unshown_entry_offered_by_a_caller_who_may_not_know_is_judged_fresh`,
   `an_unshown_entry_is_a_duplicate_only_to_a_caller_who_may_know`,
   `the_final_check_hides_an_unshown_entry_and_its_conflicts_only` and
   `the_shown_map_follows_every_write` in
   `rust/shekyl-mempool/src/pool_tests.rs`); over a real spend, a duplicate
   and a conflict of a stem entry find room and are concealed while the
   operator and a shown entry's caller are told the conflict
   (`the_pool_holds_one_spender_per_image_refuses_duplicates_and_the_floor`,
   `a_peers_duplicate_pays_for_its_proofs_until_the_transaction_is_shown`,
   `a_conflict_with_an_unshown_spend_is_concealed_from_a_peer_only`). The
   seal needs no runtime test: building a `FreshWork` outside the walk does
   not compile (`a_concealed_answer_needs_the_walk.rs`, nightly by
   `trybuild-ignored`); a duplicate the engine would have to conceal, a
   concealed answer to the owner and a CEN-I7 on a stem spender told to a
   foreign caller are faults (`an_unsealed_duplicate_to_conceal_is_a_fault`,
   `a_concealed_answer_to_the_owner_is_a_fault`,
   `an_embargoed_conflict_is_the_owners_alone`).

---

## 11. Reversion clauses (rule 21)

| Rejected disposition | Reopen criterion (substrate-anchored) | Re-evaluation shape |
| --- | --- | --- |
| `diffused` payload deleted (D4) | The staking-wallet persona-rotation timing budget proves chain-confirmation latency too slow: drain-and-rotate couples submit-liveness to rotation timing (a drain tx held too long stalls rotation with the GF-4 co-triggered-firewall consequence), and confirmation latency (blocks) is slower than an own-daemon relay signal (seconds) | Staking-lifecycle sim reconciled against persona-churn cadence; if it reopens, the field returns **own-daemon-trusted-only** with a trust-tier provenance marker — never as flat wire truth |
| `PreviouslyEvicted` deleted (D3) | FCMP++ ref-age mechanics change such that aged-out resubmits stop resolving to definite verdicts (e.g., unbounded reference validity in a V4 proof system) | Contract amendment round against the then-current §8 matrix |
| Dedicated txid-status RPC rejected | A consumer emerges that legitimately cannot hold tx bytes (hardware-wallet flow where the host discards them) **and** own-daemon deployment | Threat-model review (§7.3 oracle analysis re-run); privacy sign-off gate |
| `do_not_relay` deleted | A staged-broadcast design (SP-T2/T4 successors) needs admit-without-announce as a wire-level operation rather than a regtest configuration | Design round in the staged-broadcast doc, citing this table |
| Rebuild cool-off default 0 | Multi-daemon egress or third-party-daemon support lands (the single-egress theorem dissolves) | The multi-daemon design round must, before shipping: set a nonzero cool-off default, activate §7.2's untrusted rider (all five rows), and verify the proof workers' count and the per-source bound (F39, §4.4) against public-RPC load — the three are one prerequisite bundle |
| C++ interim anything (there is none — the verdict is born in Rust) | n/a — recorded to memorialize round 2's rejection of the patch-C++ shape | n/a |
| Health-based wallet branching own-daemon-gated (F32) | Multi-daemon reopen | Same round as the cool-off row; peer count + sync height + fee params + construction-time chain view enter as untrusted remote metadata |
| New top-level `SubmitVerdict` tags rejected (F38 — additive rejection semantics go under `RejectCause`) | A genuinely new **non-rejection** disposition emerges that no `RejectCause` variant can express (a new stable state of the submitted bytes, not a new reason for refusing them) | Coordinated wire-version bump: contract amendment round, skew-test extension, dual-version deployment window — never a silent tag addition |
| Submit-path verification cache rejected (F41 — constant-work-on-Conceal): no kept proof result and no cache on the RPC path | Measured proof-worker load on a production-shaped workload that the per-source bound and the proof workers' count (F39, §4.4) demonstrably cannot absorb (the DoS-relief siblings must be shown insufficient first, not skipped) | Perf design round that cites F41. A fast path for an answer the caller may already know (in chain, shown, the operator's own) is the anticipated safe form; those duplicates skip the proofs already (§3.1, ruling C). Touching the concealed path requires **equal delay** (exemption is the default), and the §10 item-9 obligations stay green through the change — a red is a rejected PR, not a test to update |

---

## 12. PR sequence (short-lived branches off `dev`; each lands within rule-06 bounds)

**Status (2026-07-05): all six PRs landed on `dev`** — PR-1 as #244/#247
(design doc + in-place amendment), PR-2 as #245, PR-3 as #246, PR-4 as
#248, PR-5 as #249, PR-6 as #250. The F40 wire amendment (§10 item 1)
landed separately as #254. The wallet-side execution remainder — the §5.3
`SubmitLifecycleDriver` (watchdog actor over the landed kernel), the F40
targeted re-scan executor, and its F40-R2 fruitless-rescan breaker —
**landed 2026-07-05 on `feat/submit-lifecycle-driver`**, closing the
`AlreadyInChain` obligations tracked in `docs/FOLLOWUPS.md`. The
`P`-bound probe routing through stored `PBoundBytes` remains the one open
seam (rides the 2c-2b request path per decision 5 of the driver plan).

| PR | Content | Gate |
| --- | --- | --- |
| 1 | **This document** | Design rounds converged (rounds 1–6 recorded); F30 folded from first draft; round 6 amended in place (F14 resolution + freeze-gate hardening) |
| 2 | `rust/shekyl-rpc-types`: the §2 enums + request/response types, serde round-trips, skew tests, txid KAT | Contract freeze requires §8 ⚠-rows resolved (incl. §8.7.1 BP1/SC1) |
| 3 | Daemon: admission engine in `shekyl-daemon-rpc` (generic over `SubmitStateShim`) with the Phase-C concurrency cap (F39) and the Phase-D fee re-gate (F34), three C++ shims (archival fact legs included), typed axum route, **two separately-scoped F22 defect commits**, race suite + embargo test + FFI round-trips + fuzz target + regtest coverage. Legacy endpoint dual-serves from here | §10 items 2–7 green |
| 4 | Wallet cutover: typed `publish_transaction`, `TxSubmitOutcome` reshape + per-cause dispositions + `Malformed`/`FeeTooLow` loop-breakers (F28/F37), watchdog scaffolding (chain-confirmation-keyed held tracking, escape ladder with presence branching, health-context consumption, horizon inside the 1.5-day re-relay bound), retire `AlreadyKnown`, construct `ProofStale`, move spent-marking off submit-accept to the **persisted** awaiting-confirmation state with both §2.6 release paths (F14); both submitters share the mapping | §10 item 8 green |
| 5 | Deletions per §9 enumeration (greps re-run as completeness check) | old-path regression pin captured in PR-3 |
| 6 | Docs sweep per rule 91: `docs/DAEMON_RPC_RUST.md`, `PHASE_2A_SEND_PATH.md` (three-bucket language → Result shape), `SHEKYLD_PREREQUISITES.md` §5, FOLLOWUPS close-outs (`fcmp_root_stale`), SP-T4a comment rewrite, `CHANGELOG.md` | — |

---

## 13. Mission-hierarchy note (rule 00)

- **Priority 1 (security/PQC) — advanced and binding for:** untrusted-input
  parsing and amount/fee arithmetic move to Rust (`RULE_20_RUST_VS_CPP` categories 3 and
  4); proofs run on the pool's proof workers, never on the thread every
  door waits on (§4.4); the F22 leg-2 fix removes a live
  mine-an-invalid-block defect; the admission choke point (§3.5) holds an
  entry only with the door's own proofs, so no unearned entry reaches a
  template.
- **Priority 2 (privacy) — binding for:** the txid-status-RPC rejection
  (§7.3), wire minimalism (§2.2), the `diffused` deletion (chain-confirmation
  keying is trustless where a relay claim was trusted metadata), the escape
  ladder's never-auto-rebuild rule (§7.4), the F31
  no-origin-relay-pulse semantics, the F14 awaiting-confirmation durability
  (a wallet restart cannot self-inflict a same-key-image broadcast, §2.6),
  the F37 `FeeTooLow` bound (fee-driven rebuilds leak co-ownership per
  iteration), and the F30 mechanization that armor-plates all of these
  against rule-60-style erosion.
- **Priority 3 (outlast the team) — binding for:** the single-Rust-definition
  contract with named skew rules and the F38 schema-evolution rule that
  keeps the skew guarantee durable rather than incidental (§2.3), the
  one-offer seam to the pool's owner (§4), the liveness
  hand-off sentence that survives the plan boundary, and this document's
  decision record.

P2P consensus ingestion is untouched throughout; this series changes the
wallet↔daemon wire and the RPC-side admission path only.
