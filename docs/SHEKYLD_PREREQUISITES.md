# `shekyld` Prerequisites for the V3 Wallet Rust Rewrite

This document consolidates the Phase 0 audit of `shekyld` (the Shekyl
daemon) against the prerequisites declared by the
[V3 wallet Rust rewrite plan](./design/WALLET_REWRITE_PLAN.md) (in-repo
continuation of the original `shekyl_v3_wallet_rust_rewrite` Cursor plan).
The plan's later phases assume specific daemon-side capabilities; this
document records what exists, what does not, and what (if anything)
must be filed as a separate daemon-side follow-up before the
dependent wallet phase can proceed.

The file is **plural** (`PREREQUISITES`, not `REGTEST` / `FEE_ESTIMATES`)
so future Phase 0 audits can append rather than spawn new files. New
audits go in their own top-level section at the bottom of the file.

**Output of:** PR 0.3 of the rewrite plan.
**Audit date:** 2026-04-25.
**Scope:** the daemon binary `shekyld` and its JSON-RPC surface as it
exists on `dev` at this date. Wallet-side code (`wallet2.cpp`,
`shekyl-wallet-*` Rust crates) is referenced only as evidence of what
the daemon currently exposes; wallet-side rework belongs to the
Phase 1+ rewrite, not to this audit.

**Cross-links.** Wallet-side decisions that consume this audit live in
[`docs/V3_WALLET_DECISION_LOG.md`](V3_WALLET_DECISION_LOG.md):
"`shekyld` fee estimate priority bucket positional mapping" and
"`shekyld` fee policy version is absent; wallet uses `Option<u32>` for
forward compat" (both 2026-04-25). The daemon-side V3.1 follow-up that
addresses §3 of this audit lives in [`docs/FOLLOWUPS.md`](FOLLOWUPS.md)
under "V3.1+ — Legacy C++ → Rust rewrite scope" → `shekyld
fee_policy_version daemon-side exposure`.

---

## 1. Instant-mining regtest mode (Phase 6 prerequisite)

### Verdict: PRESENT — usable, with V3-specific caveats

`shekyld` has a regtest network (`--network regtest`), the
`generateblocks` JSON-RPC method, and a fixed-difficulty
lever (the `dev-difficulty` row, regtest only). A Rust integration-test harness can spawn
`shekyld` and drive an end-to-end transfer cycle without waiting for
real-network PoW, but several Shekyl-genesis differences mean the
regtest path is **not** a free pass on V3 consensus rules.

### What works today

**Network type.** Regtest is a network like the others
(`NETWORK_IDENTITY.md` NI-Q8): a row of the network table with its own
genesis, network id, address prefixes and ports
(`rust/shekyl-network/src/lib.rs:570-579`). It shares no constant with
mainnet. The daemon is all Rust (`P2P_3_REMNANT_CUTOVER_BRIEF.md` §1):
there is no C++ core and no second copy of the table.

**CLI activation.** `--network regtest` selects `Network::Regtest`; the
daemon builds the node from that row — the chain rules
(`rust/shekyl-node/src/lib.rs:911`), the network identity and the p2p
plan (`rust/shekyl-daemon/src/run.rs:101`, `:303`). The `network` row
takes one word, so no second network can be named. Companion rows:

- `--dev-difficulty <N>` — pin difficulty to a constant. Unset means
  "use adaptive difficulty," so for instant-mining the harness must pass
  `--dev-difficulty 1` (or another small value); the lever is data on
  the rule set, `DifficultyRule::Fixed`
  (`rust/shekyl-chain-rules/src/rule_set.rs:433-446`).
- `--clearnet off --tor off` — no listener and no dial (recommended for
  hermetic tests). The store persists across runs in the data directory;
  a fresh chain is a fresh directory.

**On-demand block generation.** The JSON-RPC method `generateblocks`
exists (`src/rpc/core_rpc_server.h`,
`src/rpc/core_rpc_server.cpp:2234–2305`). It loops
`getblocktemplate` → `find_nonce_for_given_block` (RandomX longhash) →
`submitblock` for the requested count. It is an armed test lever
(`RPC_CHANNEL.md` §6.1): served on the owner's socket only, and only
when the daemon starts with `--dev-rpc`, which it announces in its log.
Without the switch the RPC layer refuses it on every network, so the
integration harness starts the daemon with `--dev-rpc` and a private
`--rpc-socket-dir`, and calls it on the socket there. No plaintext
listener serves it: the full-access one is deleted (RT-W12).

**Proof-of-life tests.** The Python functional tests that
historically demonstrated `--regtest` + `generateblocks` invocation
(`tests/functional_tests/blockchain.py`, `daemon_info.py`,
`transfer.py`, `mining.py`, `p2p.py`,
`functional_tests_rpc.py:37–77`) were deleted outright in the
Phase 2 of the Electrum-words removal series (PR #58); the
working invocation pattern is preserved in this doc's "Working
CLI invocation" subsection below and in the design notes for the
forthcoming Shekyl-native end-to-end harness
(proposed placement `tests/integration/wallet_e2e/` — directory does
not exist yet; final layout is design-doc output, not pre-decided,
per [`FOLLOWUPS.md`](./FOLLOWUPS.md) V3.1
"Shekyl-native end-to-end wallet/daemon test harness").

### Working CLI invocation

```bash
shekyld \
  --network regtest \
  --clearnet off --tor off \
  --dev-difficulty 1 \
  --data-dir ~/shekyl-regtest \
  --log-file ~/shekyl-regtest/shekyld.log
```

Run as its owner, the daemon serves this account on the owner's socket in
the session directory; `shekyl-cli --network regtest` reaches it there.

The chain persists across daemon restarts in the data directory. It
cannot sit under a directory another account can write, `/tmp` included:
the daemon refuses it (`config.data-dir.ancestor-writable`).

### V3-specific caveats

**FCMP++ tx-type enforcement is bypassed on `FAKECHAIN`.**
`src/cryptonote_core/blockchain.cpp` wraps the
`CTTypeFcmpPlusPlusPqc` enforcement, version bounds, and input-count
limits in `if (m_nettype != network_type::FAKECHAIN) { ... }`. Regtest
will accept legacy/test-generator txs that would be rejected on
mainnet. **Implication:** regtest is suitable for harnessing wallet
flows end-to-end, but a regtest-green wallet test does not by itself
prove the wallet builds valid V3 transactions for mainnet. The Rust
integration tests must explicitly construct FCMP++ transactions and
verify them against mainnet rules in a separate test layer (e.g.,
KAT-driven validation of the proof bytes).

**`curve_tree_root` header field is checked on every nettype, `FAKECHAIN`
included** (since PR #623, 2026-09-05; CEN-B5). `handle_block_to_main_chain`
compares the header against the tip root at admission, before the block is
written, with no nettype wrapper — the earlier `m_nettype != FAKECHAIN`
skip hid an S1 (the check read the post-add root and would have rejected
block 60 on every real network) and was retired together with the fix.
Regtest blocks therefore cannot carry placeholder roots: the daemon's own
template fills the real root, and the core_tests generator computes it
through the Rust curve-tree client (`shekyl_curve_tree_replica_*`). FCMP++
verification reads `m_db->get_curve_tree_root_at_height` as before, so
header coherence and proof anchoring are now both exercised on regtest.

**FCMP++ reference-block age rules still run.**
`src/cryptonote_core/blockchain.cpp` is **not** wrapped in a
`FAKECHAIN` skip. V3 spends must reference a curve-tree root from a
sufficiently-aged block, in regtest just as on mainnet. The harness
must therefore mine enough blocks before constructing test transfers
for the curve-tree state to be valid; "spawn daemon, build tx
immediately" will fail validation.

**PoW is not bypassed.** `check_hash` runs in the block path
(`src/cryptonote_core/blockchain.cpp`). With
`--fixed-difficulty 1` the work is trivial (microseconds per block on
modern hardware), but the path is exercised. There is no separate
"skip PoW" toggle.

**PoW is the Rust RandomX v2 light-mode verifier, in the daemon and in
`generateblocks`.** Since the Phase 3/4 cutover
([`design/RANDOMX_V2_RUST.md`](./design/RANDOMX_V2_RUST.md) §2)
`shekyld` links only the Rust verifier (`shekyl_pow_randomx_v2_hash`);
`find_nonce_for_given_block` and the built-in `start_mining` miner hash
through that same light-mode path, so harness hashrate expectations
should be set against a verifier, not a miner. The default daemon build
does **not** compile or link the RandomX v2 C library.
`-DBUILD_RANDOMX_V2_DIFFERENTIAL_HARNESS=ON` / `-DBUILD_RANDOMX_V2_MINER_LIB=ON`
are opt-in harness and out-of-process-miner reference builds and never
change what `shekyld` links (`scripts/ci/check_randomx_symbol_isolation.sh`
is the gate). A harness that needs fast block production on a real
difficulty uses an external miner over this node's `get_block_template`
/ `submitblock` RPC — a miner that speaks another coin's template
dialect will not produce accepted blocks.

**Regtest block version.**
Regtest uses the same constants as the issued networks:
`CURRENT_BLOCK_MAJOR_VERSION` (1) and `CURRENT_BLOCK_MINOR_VERSION` (0)
at every height. There is no fork table and no height at which the
rules change (`completed/CXX_VERSION_GATES.md` §5).

### Pre-existing harness gaps (not blocking, but worth filing)

The Python functional tests under `tests/functional_tests/` were
deleted outright in the Phase 2 of the Electrum-words removal
series (PR #58, `feat/electrum-words-removal-phase2-rpc-deletion`)
per [`ELECTRUM_WORDS_REMOVAL_PLAN.md`](./completed/ELECTRUM_WORDS_REMOVAL_PLAN.md)
Phase 2 work item 9 (reassessed). The harness invoked binaries
named `monerod` and `monero-wallet-rpc` (which do not exist in the
Shekyl tree — the renamed binaries are `shekyld` and
`shekyl-wallet-rpc`), embedded Monero-format addresses
(`42ey...`), and was already silently skipped in CI for the
lifetime of the Shekyl tree. The Shekyl-native end-to-end harness
(proposed placement `tests/integration/wallet_e2e/` per the
rewrite plan in [`FOLLOWUPS.md`](./FOLLOWUPS.md) V3.1; final
layout is design-doc output, not yet committed) will spawn
`shekyld` directly with raw-seed restore on testnet/fakechain via
the `shekyl_account_generate_from_raw_seed` FFI; that work is a
separate planning activity tracked in `docs/FOLLOWUPS.md`.

### Pre-task verdict (regtest)

**No `shekyld` change required for Phase 6 to start.** The Rust
integration harness can be built against the existing `--regtest` +
`generateblocks` surface. The V3-specific caveats above are
test-design constraints (mine enough blocks for curve-tree validity,
do not assume `FAKECHAIN` enforces V3 tx-type rules) rather than
daemon bugs that need fixing first.

---

## 2. `get_fee_estimate(s)` daemon RPC (Phase 2a prerequisite)

*This section records the Phase 0 audit at its date (2026-04-25), against
the C++ handler and epee structs it quotes. The method is served by Rust
now, and its current shape is `shekyl-rpc-types`'s `GetFeeEstimateRequest`
(no parameters) and `GetFeeEstimateResponse` (`status` and a three-slot
`fees`), at `CORE_RPC_VERSION` 3.57. Of what the audit describes below,
the scalar `fee` is gone, and so are the fourth slot, `grace_blocks` and
`quantization_mask` ([`FEE_LADDER_DERIVATION.md`](design/FEE_LADDER_DERIVATION.md)
FL-R25, FL-R26 and FL-R27).*

### Verdict: PRESENT — singular `get_fee_estimate`, positional 4-slot fee vector, no name-keyed buckets

`shekyld` exposes a JSON-RPC method named `get_fee_estimate`
(singular). Its response is **not** a single value; it returns a
4-element `fees` vector representing the four 2021-scaling tiers,
plus a duplicate `fee` field (= `fees[0]`) and a
`quantization_mask`. The vector is **positional** — the wire format
does not carry string names like `{"slow": ..., "normal": ...}`. The
priority-name layer lives on the wallet side (currently
`fee_priority::{Unimportant, Normal, Elevated, Priority}` in
`src/wallet/fee_priority.h:14–21`), mapping to indices 0–3.

### Wire shape

`src/rpc/core_rpc_server_commands_defs.h:2245–2271`:

```cpp
struct COMMAND_RPC_GET_BASE_FEE_ESTIMATE
{
  struct request_t : public rpc_access_request_base {
    uint64_t grace_blocks;
    // ...
  };
  struct response_t : public rpc_access_response_base {
    uint64_t fee;
    uint64_t quantization_mask;
    std::vector<uint64_t> fees;
    // ...
  };
};
```

Internal C++ name: `COMMAND_RPC_GET_BASE_FEE_ESTIMATE` /
`on_get_base_fee_estimate`. JSON-RPC method name on the wire:
`get_fee_estimate` (`core_rpc_server.h`, lines 173 to 174 at the audit's tree; served by Rust since).

### Filling logic

`rust/shekyl-daemon-rpc/src/methods.rs:1063-1072`. The version gate that
once chose a legacy single-`fee` branch is deleted. The handler always
fills `fees` with the three priced tiers of the ladder the chain rules
derive at the connecting height (`fee_ladder_at`,
`rust/shekyl-daemon-rpc/src/store_facts.rs:532-543`); the array type
admits no other length.

**Wallet-side consequence (2026-08-17, PR #490; arity FL-R25).** The
wallet no longer accepts a scalar-only reply. It previously synthesized
a tier band from `fee` as `(×1, ×5, ×1000)` when `fees` was absent —
an invented ladder with no daemon behind it, whose `×1000` priority
exceeded the wallet's absolute fee cap for any base fee above 100 and
so got the *whole* snapshot refused, Economy included. A reply without
a `fees` array of **exactly three** numeric tiers is now a malformed
estimate (`RpcError::InvalidFee`). **A daemon serving this wallet must
emit `fees[]` of length 3** — every `shekyld` does, by the paragraph
above; the requirement is stated here so a future non-`shekyld`
implementer is not left to infer it. A four-slot reply is refused,
not read as a longer three-slot answer.

### Tier semantics

`src/cryptonote_core/blockchain.cpp` marshals
`shekyl_economics::FeeLadder::as_slots`:

```text
fees[0] = economy     // Fl
fees[1] = standard    // Fn
fees[2] = priority    // Fh
```

The three entries are **not** wallet-priority-named on the wire.

### Existing wallet-side mapping

The C++ wallet maps fee priority to a fee-vector index in
`wallet2::get_base_fee` (`src/wallet/wallet2.cpp:7985–8005`):

```cpp
uint64_t wallet2::get_base_fee(fee_priority priority) {
  priority = fee_priority_utilities::clamp_modified(priority);
  priority = fee_priority_utilities::decrease(priority);
  std::vector<uint64_t> fees;
  m_node_rpc_proxy.get_dynamic_base_fee_estimate_2021_scaling(
      FEE_ESTIMATE_GRACE_BLOCKS, fees);
  // ...
  return fees[fee_priority_utilities::as_integral(priority)];
}
```

The five-level enum (`Default`, `Unimportant`, `Normal`, `Elevated`,
`Priority`) compresses to four after `Default` → bucket-map and
`decrease` clamps; the four non-default levels then index `fees[0..3]`
directly.

### Hardcoded multiplier table is dead code

`src/wallet/wallet2.cpp:7919–7961` defines `get_fee_multiplier` with a
hardcoded `fee_steps` table per fee algorithm. Repo-wide grep
confirms this method has **no live callers** in the active transfer
path (`create_transactions_2` at `wallet2.cpp:9144–9145` uses
`get_base_fee(priority)` directly). The multiplier table is residue
from pre-2021-scaling fee logic and is functionally inert. It is
included in the Phase 5 deletion sweep along with the rest of
`wallet2.cpp`.

### Pre-task verdict (fee-estimate RPC)

**No `shekyld` change required for Phase 2a to start.** The Rust
wallet's `Wallet::send` can call `get_fee_estimate` and consume
`fees[0..2]` directly. The live priority-name binding is
`Economy = fees[0]`, `Standard = fees[1]`, `Priority = fees[2]`, with
a `Custom(u64)` escape hatch for explicit per-byte fee in atomic
units. (The plan's prior wording referred to "named per-bucket fee
estimates from the daemon"; this audit confirms that names are
wallet-side, not wire-side. The decision is unchanged in substance —
daemon supplies the numbers, wallet supplies the names — but the
implementation now binds names to known positional indices rather
than parsing them from a daemon-supplied map.)

The wallet-side sanity ceiling
(`FeeEstimatorError::DaemonFeeUnreasonable`) remains binding: a
non-monotonic `fees[]` band, or any `fees[i]` whose effective
weight-1 charge (mask rounding included) exceeds the derived
era-maximum cap (`absolute_fee_rate_cap()` — the structural bound, every
factor at its own extreme: 218,453,333 atomic-units/weight at canonical
parameters), causes the
wallet to refuse the build (and the fee quote) with a typed error. The ceiling is wallet
policy, not daemon config. An intra-snapshot 10× `fees[2]/fees[0]`
lock is *not* applied — honest 2021-scaling `Fh/Fl` exceeds 10×.

---

## 3. Fee policy / rules version exposure

### Verdict: ABSENT — file as daemon-side follow-up, NOT a Phase 0 blocker

`shekyld` does not expose a fee policy version in any form. There is
no `fee_version` field on `get_fee_estimate`'s response, no
`fee_policy_id` on `get_info`, and no separate `get_fee_policy_version`
RPC. The closest available signal is the daemon binary version
(`get_version` JSON-RPC), which is not a fee-rules epoch.

### Evidence of absence

**`get_fee_estimate` response:** the struct at
`src/rpc/core_rpc_server_commands_defs.h:2245–2271` contains `fee`,
`quantization_mask`, `fees`, and the inherited
`rpc_access_response_base` (status, untrusted, etc.). No version
field.

**`get_info` response:** the struct at
`src/rpc/core_rpc_server_commands_defs.h` contains height,
difficulty, daemon version, protocol version, Shekyl-NG economics
fields, peer counts. No `fee_version` / `fee_policy_id`.

**No dedicated RPC.** Repo-wide grep over `src/rpc/` for
`fee_version` / `fee_policy` / `fee_rules_version` returns no results
in any RPC definition file (`core_rpc_server.h`,
`core_rpc_server_commands_defs.h`, `core_rpc_ffi.cpp`).

### Why this matters and why it is deferrable

The wallet's `Wallet::send` path needs to know what fee rules apply
when building a transaction. If `shekyld` later changes its fee
policy (different base-fee math, different per-bucket scaling rules,
a network-level fee market change activated at hard fork), the wallet
needs a way to detect "this daemon's fee policy is newer than I know
about" and refuse to build until the wallet code understands the new
rules. Without that signal, the wallet either silently builds against
stale assumptions or has to over-pay to a hand-cranked safety margin.

For V3.0 launch, this gap is **not blocking**. V3.0 launches with
whatever fee policy `shekyld` has at that moment, and any subsequent
fee-policy change happens via hard fork; the wallet binary is rebuilt
and redeployed against the new `shekyld` at fork time. The wallet
binary version itself is implicitly the fee policy version for that
launch cycle.

After V3.0, when the fee policy is potentially upgraded
mid-version-cycle (e.g., a fee-market parameter tuning at a future
hard fork), the absence of an explicit `fee_version` becomes
load-bearing. The wallet would then have no in-band way to detect
that the daemon's rules changed unless the wallet binary version is
strictly synchronized with the daemon binary version, which is a
deployment constraint that is fine for the CLI but awkward for
GUI/mobile wallets that ship on slower update cycles.

### Recommendation

File a daemon-side follow-up at `docs/FOLLOWUPS.md` under the V3.1+
section (alongside the `wallet2.cpp` rewrite scope and the typed
LMDB transactional wrapper):

> **`shekyld` fee policy version exposure.** Add a
> `fee_policy_version: u32` field to either `get_fee_estimate`'s
> response or `get_info`'s response (preference: `get_fee_estimate`,
> since the version is logically scoped to fee semantics). The field
> increments any time the fee math, the per-bucket scaling rules, or
> the priority-to-bucket mapping changes. The Rust wallet detects
> "version > known_max_version" at refresh time and refuses to
> build new transactions until the wallet binary is updated, with a
> clear typed error (`TxError::DaemonFeePolicyUnknown { observed,
> known_max }`). Target version: V3.1.

The wallet rewrite plan does **not** wait for this. Phase 2a builds
its fee logic against the current 4-tier positional response and
treats the field as `Option<u32>` for forward compatibility — the
wallet sends a `fee_policy_version` in its config and refuses
transactions if the daemon ever returns a value strictly greater. If
the daemon never adds the field, the option stays `None` and the
wallet behaves as today. If the daemon adds the field in V3.1, the
wallet starts honoring it without a wire-format break.

---

## 4. Summary table

| Prerequisite                   | Verdict   | Phase blocked | Daemon change needed? |
|--------------------------------|-----------|---------------|-----------------------|
| Instant-mining regtest mode    | PRESENT   | Phase 6       | No                    |
| `get_fee_estimate` RPC         | PRESENT   | Phase 2a      | No                    |
| Fee policy / rules version     | ABSENT    | (post-V3.0)   | Yes — V3.1 follow-up  |

**Phase 0 release gate verdict.** All three audit items resolve
favorably for the rewrite plan. Phase 6 (integration tests) and
Phase 2a (`Wallet::send`) can proceed against the existing daemon
surface. The fee-policy-version absence is filed as a V3.1 daemon-side
follow-up, not a Phase 0 blocker — Phase 2a builds a forward-compatible
client that gracefully consumes the field if it appears later.

---

<!-- Append new Phase 0 audits below this line, each as its own ## section. -->

## 5. Stale FCMP++ root signal on `send_raw_transaction` (Phase 6 prerequisite)

> **RESOLVED (2026-07, submit-verdict series).** The reactive stale-root
> signal now exists — not as the `fcmp_root_stale: bool` flag this audit
> recommended, but as `RejectCause::StaleRoot` in the typed
> `SubmitVerdict` contract ([`DAEMON_SUBMIT_VERDICT.md`](design/DAEMON_SUBMIT_VERDICT.md)
> §2.1), computed by the Rust admission engine and consumed by the
> wallet's per-cause disposition table (§2.5: reservation preserved,
> rebuild against a fresh root). The `send_raw_transaction` endpoint this
> audit describes was **deleted** (§9.3) along with the eleven-boolean
> reply schema; the FOLLOWUPS item below is closed. The section is kept
> as the audit record; the evidence line numbers refer to the pre-series
> tree.

### Verdict (historical): ABSENT — file as daemon-side follow-up, NOT a Phase 2a blocker

`shekyld` does not expose a signal that distinguishes "this transaction's
FCMP++ membership proof references a curve-tree root I no longer accept"
(reference block too old / too recent / not found) from a generic
transaction-verification failure. A stale-root rejection and a genuinely
malformed transaction produce the **same** `send_raw_transaction` reply, so a
wallet cannot reactively detect the recoverable stale-root case.

### Evidence of absence

**Validation sets only the generic flag.** Reference-block age/identity
validation in `src/cryptonote_core/blockchain.cpp` (the FCMP++
reference-block rules, **not** wrapped in a `FAKECHAIN` skip per §1) detects
the staleness conditions as **distinct** points — not-found (`:3803`),
too-recent (`:3811`), too-old (`:3822`), depth-out-of-range (`:3846`) — but
signals every one through `tvc.m_verifivation_failed = true` with no
dedicated sub-flag. There is no `m_fcmp_root_stale` /
`m_reference_block_too_old` member on `tx_verification_context`. (Detection
already exists; only the flag is missing — surfacing the signal is
mechanical, not a verification rewrite.)

**The RPC reply collapses it.** `on_send_raw_transaction`
(`core_rpc_server.cpp`, lines 1334 to 1368 at the audit's tree; the handler
is gone with the C++ submit path, `DAEMON_SUBMIT_VERDICT.md`) maps the
verification context to
the reply: it sets dedicated booleans only for `double_spend`, `invalid_input`,
`invalid_output`, `too_big`, `overspend`, `fee_too_low`, `too_few_outputs`,
`tx_extra_too_big`, and `nonzero_unlock_time`. A generic
`m_verifivation_failed` (which a stale root produces) yields
`status == "Failed"` with **no flag set and an empty `reason`** — the specific
cause is only logged server-side, never propagated to
the client.

### Why this matters and why it is deferrable

FCMP++ membership proofs are bound to a curve-tree `tree_root` snapshot
(`PHASE_2A_SEND_PATH.md` §3.4). Between build and submit the chain advances and
the daemon can reject a transaction because its proof references a root the
daemon no longer treats as valid. This is **recoverable** — the remedy is
rebuild-against-fresh-root, re-sign, re-submit, preserving the spend selection
— and the wallet would like to drive a bounded rebuild loop
(`TxSubmitOutcome::ProofStale`) rather than discarding the reservation.

For V3.0 / Phase 2a this gap is **not blocking**. The wallet's
`DaemonClient::submit_transaction` (§3.6 honest-subset mapping) maps the
generic `Failed` bucket — which includes a stale root — to
`DaemonRejectedTerminal { Malformed }`. The **proactive** guard
(`reference.rs` validity horizon / `should_reanchor`,
`select_reference_height`, §5.4) bounds how
stale a built proof can become before the wallet pre-emptively rebuilds, so the
reactive signal is a backstop, not the primary defense. Treating every generic
`Failed` as possibly-stale is explicitly rejected: it would misclassify real
build-path defects as recoverable and drive pointless rebuild loops.

### Recommendation

File a daemon-side follow-up at `docs/FOLLOWUPS.md`:

> **`shekyld` stale-FCMP++-root signal on `send_raw_transaction`.** Add a
> `tvc.m_fcmp_root_stale` member and a dedicated rejection flag
> (`fcmp_root_stale: bool`) to the `send_raw_transaction` reply, set at the
> **recoverable** reference-block validation points
> (`blockchain.cpp:3801–3855`) — not-found (`:3803`), too-old (`:3822`),
> depth-out-of-range (`:3846`) — but **not** too-recent (`:3811`), which is
> not a rebuild-against-a-fresher-root case. The Rust wallet's
> `submit_outcome_from_response` then splits
> `TxSubmitOutcome::ProofStale` out of the generic `Malformed` bucket and
> drives the §3.6 bounded rebuild loop. Target version: V3.1 (Phase 6
> end-to-end harness consumes it).

The wallet rewrite plan does **not** wait for this. Phase 2a ships the
`ProofStale` variant unconstructed and relies on the proactive horizon; the
reactive path lights up additively when the daemon flag appears, with no
wallet wire-format break.

### Pre-task verdict (stale-root signal)

**No `shekyld` change required for Phase 2a to start.** The `ProofStale`
detection is the only thing gated, and it is deferred to Phase 6 behind this
prerequisite. Phase 2a builds the forward-compatible mapping that consumes the
flag when it lands.
