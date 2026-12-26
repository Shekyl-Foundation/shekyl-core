# Shekyl Genesis Transaction / Block Wire Format — Specification

**Status:** Round 0 **approved** 2026-06-20. Freeze-gate (§6) **resolved for
Wave 1**: Q11 resolved (staking is the `P` model — cleartext `txout_to_staked_key`
+ `txin_stake_claim` shed; the bond floor is *public-but-covered-and-dissociated*
on the `bond_post` arm, no spend-surface impact) and merged into Q4; Q12 resolved
(genesis tx **`version = 3`**, kept deliberately — `V4` = future lattice-only).
**Spec-grounded — scope A (2026-06-20).** A design-doc review (the authoritative
specs in `docs/design/`, **not** the C++/Rust code, which is known-incomplete for
Shekyl-native elements) corrected the earlier code-derived draft; §15 catalogs the
gaps with cites. **Settled Shekyl-native arms are specced here from the design
docs** — `bond_post` incl. **`bond_spend_pk`** (gate-4 §3.4.1, §9.11),
`tagged_key` output + **`tx_extra` 0x06/0x07**
(FA-6, §9.6a), corrected **`view_tag`** (ml_kem_ss/HKDF, §2.2). The **reward-emission
+ membership-only** arms are a **deferred sub-freeze** — tag + rule-interactions
pinned here, internal layout owned by their PRs (`REWARD_EMISSION_VIN_PLAN.md` /
`FCMP_MEMBERSHIP_ONLY.md`), not in code yet (§2.1). The **inherited Monero-lineage
surface** (block/header/hashing/coinbase shape/ct framing/bounds/varint) is
C++-oracle-validated and stable. **Authority:** design docs for Shekyl-native; C++
only for inherited.

**Not a freeze.** Pre-ratification obligations (review 2026-06-20, F1–F6):

1. **Impl catch-up — absorbed by the §4 clean-crate build + scanner migration, not
   standalone pre-work.** (a) `bond_spend_pk`: the **GF-1 key derivation already
   exists + is KAT'd** (`archival_p.rs:120-123,235`; `kat_archival_p_derive_v1.rs`) —
   what is open is only its **wire / consensus-record surfacing**,
   which the clean crate encodes per §9.11. **Do not patch the current
   `bond_wire.rs`:** §4 retires that encoder into the clean crate, so patching it now
   is throwaway. (b) **FA-6 ML-KEM `view_tag`** (F2): **done.** The builder
   (`construct_output`) and scanner (`scan_output_recover_with_ml_kem_dk`) already
   derive `view_tag` via `derive_view_tag_prefilter` (ML-KEM/HKDF); the old
   X25519/keccak `shared_key.rs` path was dead code and is **deleted**. A `view_tag`
   frozen as ML-KEM against a stale scanner would make **every output silently fail to
   scan** while the wire byte-corpus round-trips clean — so the **scan-time KAT** (§6
   Q13) is landed and drift-validated, closing that gap.
2. **Arm taxonomy + generalized §12/§13 (F1).** The frozen ki-ordering and
   `pqc_auths` rules were written for key-image-bearing fcmp spends; the no-ki arms
   (bond_post and the deferred emission/membership-only) don't fit
   them. §2.5 states the genesis tx shapes + mixing; §12/§13 are generalized across
   the arm taxonomy so landing a deferred arm doesn't silently move a frozen rule.
3. **Deferred sub-freezes (F3), not "frozen by reference."** `reward_emission` +
   membership-only are **not in code yet**, so their layout is a forward promise:
   genesis **tag pinned here** (emission `0x04` dense / `0x06` C++),
   rule-interactions pinned (§2.5/§12/§13), internal layout owned by their PRs.
   Landing those PRs **may refine** these rules — noted, not silent. (It's just the
   two of us — a deferred sub-freeze we adjust together beats a false "frozen.")
4. **Differential corpus** green vs the gate-(c) oracle **plus** the scan-time KAT.

Until these close, the **inherited** surface is oracle-stable and the
**Shekyl-native** surface is spec-grounded; **neither is *ratified*.**

**This document is the genesis freeze instrument** for the binary block/tx wire
format: once ratified, the Rust serializer implements *it* (not C++), the
differential corpus proves conformance *to it*, and the C++ daemon is edited to
match where we deliberately diverge. **It is not yet ratified** (the four
obligations above). §9–§14 — byte tables, bounds (per-tx + block-level), hashing
(preimage + RandomX seed), the recursive canonical-encoding invariant + reject
rules, domain constraints — **stand for the inherited surface** (C++-oracle-validated)
and are spec-grounded for the Shekyl-native additions (§9.6a/§9.11), pending
the obligations above. Scope (single wave, **no separate Wave 2**):
`gen`+`fcmp`+`bond_post` inputs (+ deferred `reward_emission` and
membership-only, §2.1), `tagged_key` output, ct, header, pow-blob, tx `version=3`.
**rule-21 reopen** (a testnet-revealed change) stays free pre-genesis. **Process:**
multi-round design ([`126-sub-pr-design-discipline`]) — consensus + FFI surface.
**Parents:** `CONSENSUS_PORT_SEQUENCE.md` (Stage 1d),
[`TRACK2_REGTEST_PARITY.md`](TRACK2_REGTEST_PARITY.md).

**Round-0 review outcome:** direction + both locked decisions approved. Two
privacy concerns raised in review were checked against source and **retracted**
(`view_tag` and `enc_labels` are Shekyl-created mechanisms, not vestige — ratify
stands); their rationale is now recorded as binding rules (§2.2, §2.3) per the §0
"document why" requirement. The freeze-gate list (§6) gained four additions
beyond the original Q1–Q5.

## 0. Posture — creation, not transcription

This is a fresh-genesis chain with no chain history. C++ is the **starting
proposal**, not the answer. For every field and every variant arm we record a
deliberate disposition:

- **Ratify** — keep exactly as C++ emits it, because it is intended (document
  *why* — a ratify with no recorded rationale is an unfinished decision).
- **Shed** — remove from the genesis format entirely (no producer, or inherited
  cruft). Requires editing the C++ oracle too (a "gate-(c)" deliberate change).
- **Reshape** — keep the capability, change the layout to drop heritage.
- **Spec** — Shekyl-native; the layout exists only in C++/`shekyl-archival-*`
  source, so writing it here is its *only* human-readable definition.

Pre-genesis is the **only** window where Shed/Reshape are free: no migration
code, just regenerated test wallets. Post-genesis each is a hardfork. Every dead
arm or vestigial field is also **consensus-critical parser-differential surface**
and **fingerprinting surface** — shedding shrinks the area two implementations
can disagree over and the area a network observer can probe, so it serves the
mission order (privacy > security > correctness, [`00-mission`]) directly, not
just tidiness.

## 1. Decisions (locked 2026-06-20)

1. **Clean Shekyl-owned crate.** The canonical serializer lives in a new
   Shekyl crate (working name `shekyl-tx-wire` — but per Q5 it owns block +
   header + PoW hashing-blob + tx, so the name undersells it; final name/placement
   per [`125-rust-architecture`], candidates `shekyl-wire` or folded into
   `shekyl-consensus`). It owns the **entire** genesis tx/block format with
   Shekyl-shaped types: one unified input enum (no split between core and archival
   arms), no `Pruned`/`NotPruned` generic, no ring vestige. The vendored
   `shekyl-oxide` `block`/`transaction`/`fcmp` serializer is **retired**;
   consumers migrate to the new crate.
2. **Clean-sheet arbitration.** Make the deliberate cuts now (shed dead arms,
   drop ring vestige, shed dust chunking) with **matching C++ edits**, so the
   differential gate tracks the *arbitrated* layout, not raw C++.
3. **`shekyl-oxide` block/tx is a permanent fork, not an upstream patch.** Monero
   cherry-picking has stopped; this is Shekyl's frozen format that merely started
   from monero-oxide. We do **not** plan to upstream it or "re-vendor to
   convergence" (that would risk a future re-vendor silently reverting a
   genesis-format decision). Crypto primitives in `shekyl-oxide` remain vendored;
   the block/tx/ct *protocol* code is ours ([`110-shekyl-first`]).
4. **This PR precedes — and is the first slice of — the broader `shekyl-oxide`
   un-vendor.** Extracting the protocol serializer here removes the part that was
   never legitimately vendored, shrinking the remaining vendored surface to the
   crypto primitives (which un-vendor handles afterward). Sequencing it the other
   way would rename the block/tx surface only to delete it here — touching the
   ~58-site surface twice. Recorded in
   [`../V3_WALLET_DECISION_LOG.md`](../V3_WALLET_DECISION_LOG.md) (2026-06-20).

### 1.1 Implementation status (2026-06-21)

The clean serializer and the first gate-(c) cut **landed** — PR #168
(`feat/shekyl-wire` → dev), a consensus atomic-flip PR:

- **`shekyl-wire` crate** — coinbase, FCMP++ spend, archival arms (incl.
  `bond_spend_pk`), hashing (§11), `tx_extra` (§9.6a), and structural validation
  (§10/§12). Coinbase block/tx/hash + `tx_extra` are **live-oracle byte-identical**
  to the daemon; the FCMP++ spend is **synthetic round-trip only** (the live KAT is
  blocked — see below).
- **Gate-(c) §5 item 2 — the dense tag renumber** — C++ `VARIANT_TAG`s + the ct type
  enum (via the `consensus_constants.json` authority + every drift tripwire), with all
  three nets' `GENESIS_TX` **re-pinned** (the genesis blob embeds the tag bytes, so the
  old-tag genesis could no longer be hashed). Dead arms are **parked at `0xf0+`**, not
  yet type-removed — that shed is §5 item 1, deferred. Daemon builds + starts + mines
  dense coinbases; full Rust workspace green (1724 tests; RandomX excluded per its gate).
- **EOF-tolerant pruned / fee-only ct shape (§4 / §9.8 / §2.5)** — `Ct::Fcmp.prunable`
  is `Option<Prunable>` and `Ct::read` is `BufRead` + EOF-tolerant: the full spend
  carries nvin `pqc_auths` + a prunable proof; the fee-only / serve-credit form ends
  right after the base (empty `pqc_auths`, no prunable). `hash()` is 4-part (pqc
  present) / 3-part (fee-only) per the C++ oracle; `validate()` is shape-aware.
  Synthetic round-trip validated; live byte/hash parity for these **post-genesis**
  shapes is pending a captured blob (as for the spend KAT).
- **Self-audit hardening pass** (multi-perspective audit + Copilot round 7) — fixed a
  latent **consensus hash bug** (the 4-part `H(pqc_auths)` preimage was missing the
  leading `varint(N)` count prefix the C++ `std::vector` archiver emits — see §11;
  invisible until the live spend-hash KAT, now pinned by a synthetic golden); enforced
  **`Null` ct ⟺ coinbase** + **PQC blob caps** in `validate()`; required a
  **coinbase-shape miner tx** in `Block::read` (so the embedded EOF ct-discrimination
  is only ever applied to a tail-less `Null`); capped **outputs at parse**; and made
  the archival `Holdings` / `BondPost.post_kind`-`bond_spend_pk` couplings **enums**
  so the silent round-trip-to-different-value shapes are unrepresentable.
- **`validate()` ⇄ oracle differential pass** (2026-06-21) — a full read of the C++
  `core::check_tx_semantic` + `Blockchain::check_tx_inputs` + `check_inputs_types_supported`
  enumerating every reject, classified context-free (mirror) vs context-dependent
  (defer), to stop discovering parity gaps one review round at a time. Fixed a real
  **consensus bug** — key-image ordering was **reversed** (oracle requires strictly
  *descending*, `memcmp(ki,last)>=0→reject`; we'd required ascending; the §12 prose +
  §2.5 table were mislabeled too) — plus enforced **empty `key_offsets`**, the input
  cap on **total `vin.size()`** (not just the key-image subset), the arm-mixing matrix
  (**serve_credit all-or-none + fee-only** — the oracle allows *multiple*, so the
  earlier "exactly one" was over-strict; **≤1 bond_post**), and **≥2 outputs** for a
  spend. Two earlier over-strict guesses were **relaxed to match the oracle**: the
  bond_post `pseudoOuts` count is left **unchecked** (the oracle exempts it — an F1/F3
  forward obligation), and multiple serve_credits are accepted. The curve checks
  (key-image domain, output-key / commitment-mask validity) and chain-state checks stay
  deferred — see the `Transaction::validate` doc for the full mirrored/deferred split.

**Landed residual:**
- **Live FCMP++ spend KAT** — `live_oracle_spend_v1.json` is the daemon-accepted
  spend captured by `e2e_fcmp_spend_accepted_by_daemon`; both language legs in
  `pruned_tx_hash_parity.rs` / `.cpp` derive the identities independently. The
  C++↔shekyl-wire spend serialization + PQC signing-preimage layout is pinned in
  [`FCMP_SPEND_SIGNING_PREIMAGE.md`](FCMP_SPEND_SIGNING_PREIMAGE.md).

**Still open** — this doc stays Round-1 *spec-grounded, ratification pending*:
- **Gate-(c) §5 items 1 / 3 / 4** — dead-arm type-removal shed; `txin_fcmp` reshape
  (drop `key_offsets`); decompose removal / single-output coinbase.
- **§8 step 4** — the ~58-consumer migration off `shekyl-oxide` block/tx. *(Scanner /
  refresh slice **landed 2026-06-23** — `ScannableBlock` is now `shekyl-wire`-typed in
  `shekyl-scanner`, fetched via `DaemonEngine::fetch_scannable_block`; what remains is
  the tx-builder spend-encode slice + the final block/tx deletion.)*
- **Non-spend Fcmp residuals** — the EOF-tolerant fee-only form (above) is in; the **§4
  `into_full`/`FullTransaction`** ergonomic is **DONE** (2026-06-25:
  `Transaction::into_full() -> Result<FullTransaction, PrunedError>` in `shekyl-wire`,
  the single typed boundary that guarantees `prunable` present). The
  **`bond_post` pseudoOuts↔spend-subset exact coupling** is **DONE** (2026-07-05, WI-2
  bond-assembly PR): `pseudoOuts` is sized by the `ToKey` (spend) subset of vin on both
  sides — `Prunable::read` takes the spend count and `validate()` pins
  `pseudo_outs.len() == n_spend` exactly; the C++ oracle's prunable serializer call
  sites (`cryptonote_basic.h` tx serializer, `tx_pqc_verify.cpp` phase-1 payload,
  `calculate_transaction_prunable_hash`, `get_pruned_transaction_weight`) now pass the
  spend-input count instead of `vin.size()`, matching the consensus pins that were
  already spend-subset-keyed (`blockchain.cpp` bond-post arm,
  `tx_verification_utils.cpp`). Pure spends are byte-identical (every vin is `ToKey`).
  What remains is the live byte/hash parity for the fee-only / bond_post shapes — the
  C++ full-tx serializer still emits an empty prunable stanza for the serve-credit
  fee-only shape where the wire form ends at the base (FOLLOWUPS). True storage-pruned
  txs (prunable dropped + external prunable hash) stay post-genesis / p2p scope.
- The F1–F6 freeze obligations and the §2.1 deferred sub-freezes remain.

## 2. The arbitration table

Source cites are `src/cryptonote_basic/cryptonote_basic.h` unless noted.

### 2.0 Genesis tag scheme (Q7 resolved — clean renumber)

**Decision:** Monero is a proven *pattern*, not a *basis*. We will never meet the
old chain on-wire, so we number tags as Shekyl needs them — from `0x00`, not the
inherited values. Input tag `0x02` is unassigned (§9.10): it is refused as any
unknown input tag, and `0x03`/`0x04` keep their values. The renumber **landed** via PR #168 (§1.1): the C++
`VARIANT_TAG`s + ct type enum now emit these dense values atomically with Rust and a
3-net `GENESIS_TX` re-pin (§5 item 2 / §7). The `§2.1`/`§2.2` "Tag" columns below are
therefore the **pre-renumber C++ source** values — historical, kept for the
disposition mapping; the live C++ **and** genesis values are this dense scheme.

```text
Genesis tags (single-wave freeze):
  Input arm                    Output arm         ct type
  0x00  gen                    0x00  tagged_key   0x00  Null (coinbase)
  0x01  fcmp                                      0x01  Fcmp (spend)
  0x02  (unassigned)
  0x03  archival_bond_post     (gate-4 join-Market/bond; carries P; JoinMarket-only at genesis)

Shed entirely (no genesis producer — removed from the tag space):
  txin/txout script + scripthash; plain txout_to_key;
  txout_to_staked_key (cleartext stake out); txin_stake_claim (cleartext claim)
```

**Staking is the `P` model, not a staking-specific arm (Q11 resolved).** Genesis
staking is transfer-shaped admission under the firewalled pseudonym `P`. The
cleartext claim wire is **deleted** for genesis, and cleartext `txout_to_staked_key`
+ `txin_stake_claim` are **shed** (`PHASE_2B_FSM_RETOOL.md:94`). What
the privacy model actually is:

- **A public bond floor *is* on the wire — necessarily.** The `bond_post` arm
  carries `bonded_total_atomic == bond_credit == bond_floor(holdings)`
  (cleartext; `==`, not `≥`), riding the CT balance
  (`Σ pseudoOuts = Σ out_masks + fee + bond_credit`,
  `rust/shekyl-archival-bond-builder/src/lib.rs`). Consensus must verify the bond
  meets the floor, so this amount **cannot be hidden**; `==` (not `≥`) closes the
  over-bond Sybil fingerprint (`PHASE_2B_FSM_RETOOL.md admission shape`).
- **Privacy = `P` dissociation + cover, not a hidden floor.** The floor is
  decorrelated from the staker by (a) the firewalled pseudonym `P`, and (b) the
  **cover**: the principal sends `bond_floor + cover` to `P`; `P` stakes the floor
  and holds the `cover` as a **confidential change-to-`P` output** in the
  surrounding CT transaction, so linking a known principal spend to the public bond
  post requires *guessing the cover* (`ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md` §SP-2.d,
  :471-516). The `cover` is an ordinary confidential `tagged_key` output — **no
  special wire field**; `CoverAmount` orchestration ships inert and lands with 2d
  bond-tx assembly (genesis-adjacent).
  - **Security crux (off-wire, genesis-adjacent):** the cover defense reduces
    entirely to the **entropy of the cover draw** (`:479-480` is "requires guessing
    the cover"). There is a built-in tension — `P` holds the cover as *working
    capital* (`:472`), and an amount chosen for operational utility pulls toward
    predictability (correlated with `P`'s activity), while the correlation defense
    wants high entropy. The `shekyl-standoff` entry-draw exists to arbitrate
    exactly this. It is a `CoverAmount` property to pin (genesis-adjacent,
    2C2B:625) — it does **not** touch the wire surface, but it is the security
    crux of the cover model and must be pinned before the bond-tx assembly lands.
- Admission + reward outputs are otherwise ordinary main-tree stealth
  (`tagged_key`, confidential); reward emission is membership-only with **no
  published nullifier/tag** (`PHASE_2B_FSM_RETOOL.md:87-94`).

So Q11 resolves: the genesis wire carries a **public, necessarily-clear bond
floor**, and the staker's real economic position is masked by `P` + cover — not by
hiding the floor. The cover rides normal CT (no special field), so there is **no
spend-surface impact**; the `bond_post` floor is frozen with Q4 (single wave, §13).

The dead `script`/`scripthash` arms are gone from the tag space entirely (not
holes). The top-level C++ `transaction=0xcc` / `block=0xbb` variant tags never
appear on the consensus blob (confirmed: no wire usage) — not a genesis surface.

### 2.1 Input arms (`txin_v`, :316)

| Tag | C++ arm | Disposition | Rationale / layout |
|---|---|---|---|
| `0xff` | `txin_gen` (:126) | **Ratify** | coinbase height (varint). |
| `0x00` | `txin_to_script` (:135,851) | **Shed** | CryptoNote placeholder, no producer. Remove from genesis tag space. |
| `0x01` | `txin_to_scripthash` (:148,852) | **Shed** | idem. |
| `0x02` | `txin_to_key` + `key_offsets` (:163,166) | **Reshape → `txin_fcmp`** (Q1 resolved) | Genesis `txin_fcmp` = `k_image[32]` **only**. `key_offsets` is consensus-**required empty** for FCMP++ inputs (`blockchain.cpp:3715`); `amount` is `0` and unused — FCMP++ membership is `shekyl_fcmp_verify` against the curve-tree root, not the legacy ring path (`scan_outputkeys_for_indexes`/`get_output_key` by amount+offsets). Both vestigial → dropped. |
| `0x03` | `txin_stake_claim` (:176) | **Shed (Q11 resolved)** | The cleartext claim wire is **deleted for genesis**. Staking is the `P` model: transfer-shaped admission, reward emission membership-only with **no published nullifier/tag** (`PHASE_2B_FSM_RETOOL.md:87-94`). No `txin_stake_claim` on the genesis wire. |
| `0x04` | `txin_archival_serve_credit_response` (:290) | **Shed** (ruled 2026-11-10, `SO-D12` 4b) | A pass is credited only from an admitted bundle (`ARCHIVAL_SERVE_CREDIT_SPEC.md`, CEN-J29–J37). No genesis input carries one; genesis tag `0x02` is unassigned (§9.10). |
| `0x05` | `txin_archival_bond_post` (:264) | **Spec + ratify + UNIFY** (gate-4 §3.4.1; JoinMarket-only) | Full layout in **§9.11** — the JoinMarket (`post_kind` `5`) carries **`bond_spend_pk`** (GF-1 debit authorizer; authorized via the surface-A `pqc_auths` slot, SA-2b), **`receipt_sign_pk[1837]`** (the persona's receipt key, mandatory since 2026-10-12 — `FN_DSA_HYBRID.md` §8, CEN-J28) and **`endpoint[32]`**, on the wire in both Rust encoders (`shekyl-wire` `BondPost`, `shekyl-archival-retention` `ArchivalBondPostVin`); the C++ `txin_archival_bond_post` decoder has no kind `5` (§9.11). *(This cell had read "incl. `bond_spend_pk`" alone; brought to §9.11's grammar 2026-10-13.)* |
| `0x04` (dense) | `txin_archival_reward_emission` | **Deferred sub-freeze** — layout owned by `REWARD_EMISSION_VIN_PLAN.md` | Staker reward-emission vin (loud reward, Form-C `reward_P(E)`; **ML-DSA-65 auth** — single-vs-dual still open, plan §2:231; membership-only backing; per-epoch dedup on the bond record `claimed_settlement_epochs`, **not** a key image). Genesis tag **pinned `0x04` dense / `0x06` C++** (plan:118 "next free binary tag 0x06"). **Not in code yet** → a forward promise, not a freeze (**≠ Q6**, which references *existing* vendored crypto). Rule-interactions pinned §2.5/§12/§13; landing its PR may refine them. |
| (no own vin tag) | membership-only spend / backing | **Deferred sub-freeze** — owned by `FCMP_MEMBERSHIP_ONLY.md` | An fcmp-class spend input **with no key_image**; authority = the `R_O` Schnorr leg (`R_O`/`s_α`/`s_y`) **inside the SAL proof** (:52,80-82), not a separate vin field or `pqc_auths` slot. Backs emission; anti-replay = the emission per-epoch dedup (the proof does **not** reject duplicate tuples, :397). Likely an fcmp **proof variant**, not a new vin tag (plan:118 reserves only `0x06`); its wire signalling of "no key image" is **owned by its PR** — the genesis format must accommodate a no-ki spend (§9.5/§12 refined on landing). |

The archival arm (`bond_post` 0x05) **is** the genesis staking-archival
input (the `P` model): the gate-4 join-Market event carrying `P`'s
`hybrid_public_key` + `p_canonical_id` (`ARCHIVAL_BOND_GATE4.md`,
`PHASE_2B_FSM_RETOOL.md` §9). Shekyl-native, no spec outside
C++/`shekyl-archival-*` — this table is its only human-readable definition and
the highest load-bearing corpus cell. They are **frozen with the rest** (single
wave, §6 Q4); fields final per gate-4 §3 + certify_draw (#165). Rule-21 reopen = a
testnet-revealed change (pre-genesis free). Genesis constraint: `bond_post ⇒
JoinMarket` (§13). (Q11 has no separate wire surface — staking rides these arms.)

### 2.2 Output arms (`tx_out`)

| Tag | C++ arm | Disposition | Layout |
|---|---|---|---|
| `0x00` | `txout_to_script` (:857) | **Shed** | dead. |
| `0x01` | `txout_to_scripthash` (:858) | **Shed** | dead. |
| `0x02` | `txout_to_key` (:859) | **Shed (Q3 resolved)** | No genesis producer — coinbase emits tagged_key; the Rust tx-builder always sets a `view_tag` (`shekyl-tx-builder/src/wire.rs:94-98` → tagged_key); the only `txout_to_key` site is legacy `wallet2.cpp:13220` building a *synthetic local* tx prefix (retiring), not an on-chain producer. **`view_tag` becomes mandatory** — every transfer output is tagged_key. |
| `0x03` | `txout_to_tagged_key` (:860) | **Ratify** (genesis `0x00`) | `key[32] view_tag(1)`. The **sole** genesis output type. |
| `0x04` | `txout_to_staked_key` (:861) | **Shed (Q11 resolved)** | Retire C++ legacy — genesis staking outputs are ordinary main-tree stealth (`tagged_key` to `P`). **No principal commitment on- or off-wire:** stake-in is a plain FCMP++ transfer, its amount hidden by the output commitment like any transfer; the `C_stake` / tier / lock metadata is a deleted claim-era artifact (`PRINCIPAL_STAKE_LIFECYCLE.md` DQ1; `design/PHASE_2B_FSM_RETOOL.md` §2.1 *Delete*). No on-chain staked-output type. |

Each output is preceded by `VARINT(amount)` (cleartext for the coinbase output;
`0` for confidential transfer outputs). With plain `txout_to_key` **and**
`txout_to_staked_key` shed, **`tagged_key` is the sole genesis output type** — the
Rust `Output` makes `view_tag` non-optional (no `Option<u8>`), so a view-tag-less
output is unrepresentable. Staking outputs are just `tagged_key` to `P`; their
commitment + lock metadata live off-wire.

**`view_tag` (1 byte) — RATIFY, derivation corrected from the spec.** A scan
fast-reject prefilter, but per **FA-6 §4.2** (the authoritative spec) it is keyed
on the **ML-KEM** shared secret, not X25519:
`view_tag = HKDF-SHA512(ikm = ml_kem_ss, salt = "shekyl-view-tag-prefilter-v1",
info = "shekyl-view-tag-prefilter" ‖ output_index_le64)[0]`
(`rust/shekyl-crypto-pq/src/derivation.rs:263`). The scanner does **universal
ML-KEM decap → view_tag compare → X25519 on match** (FA-6 §4.7). **Accepted
tradeoff (binding):** a deliberately-accepted 1-byte scan-correlation cost for the
prefilter. *(Corrects an earlier keccak/X25519 derivation that cited a stale path.)*

### 2.3 CT section

**Terminology:** *CT = confidential transaction.* There is no RingCT — Monero's
rings/decoys are gone — so this PR says **CT**, not RCT in prose. Per
`CT_SURFACE_NAMING_PIN.md`, renaming the bulk C++ `rct*` source symbols
(`ct_types.h`, the `ct_signatures` field, the `ct::` namespace) to `ct*` is
**deferred to Phase 5** (wallet2 retirement), **not** a genesis change: the
**type values are genesis-locked**, and `binary_archive` is positional (ignores
names), so identifier renames have **no genesis-wire effect**. The V3.0
public-API slice landed 2026-07-11: the `RCTType*` enum variants are now
`CTTypeNull` / `CTTypeFcmpPlusPlusPqc` (type byte values unchanged), and the
JSON-archive-only `ar.tag` names are now `ct_signatures` / `ctsig_prunable`
(affects `decode_as_json` output only — no binary-wire byte changed).

| Element | Source | Disposition |
|---|---|---|
| type byte | ct_types.h:163-170,200 | **Ratify** — already minimal: `CTTypeNull=0`, `CTTypeFcmpPlusPlusPqc=1` (Q7 dense renumber, §2.0); C++ rejects all other type values. Already created, not inherited (Monero's ~8-variant enum is gone). |
| coinbase `Null`-but-committed (`outPk`/`enc_amounts`/`enc_labels`) | ct_types.h:209-212 | **Ratify as the exception.** Shekyl-intended for FCMP++ tree-leaf commitment uniformity (Monero's null coinbase has no commitments). Explicitly **not** the spend template. |
| base: `VARINT(fee)` + `referenceBlock[32]` (Fcmp only) | ct_types.h:205-206 | **Ratify** — `referenceBlock` lives in the **base**. |
| base arrays: `enc_amounts[nout×9]`, `enc_labels[nout×9]`, `outPk[nout×32]` (no length prefix) | ct_types.h:213-280 | **Ratify** — sized by `vout`. See the `enc_labels` invariant below. |
| `pqc_auths` (non-coinbase): `nvin ×` `{auth_version(1) scheme_id(1) flags(u16 LE) hybrid_public_key(varint+bytes) hybrid_signature(varint+bytes)}` at **tx level**, EOF-tolerant on read | basic.h:334-353,491-517 | **Ratify** — tx-level, between base and prunable; read tolerates truncation (pruned form). |
| prunable (type≠Null): `VARINT(nbp)` `bpp×nbp` `VARINT(curve_trees_tree_depth)` `VARINT(proof_len)` `fcmp_pp_proof[proof_len]` `pseudoOuts[n_spend×32]` | ct_types.h:347-410 | **Ratify** — but `bpp` and `fcmp_pp_proof` interiors are a freeze gap, see §6 Q6. `n_spend` = the `txin_to_key` subset of vin (== `nvin` for pure spends; a bond_post vin carries no pseudo-out — §1.1 coupling closure, 2026-07-05). |

**`enc_labels` indistinguishability invariant — BINDING serializer rule.** Every
output carries a fixed-size `enc_label` (9 B), **real or zero-sentinel, never
elided** — so the presence/absence of a real label is unobservable to any
non-recipient. This is a normative privacy invariant, not "sized by vout"
incidentally: a future "optimization" that drops empty labels silently breaks it.
The genesis freeze nails it shut. Sources:
`rust/shekyl-crypto-pq/src/label.rs:179` (normative invariant),
`rust/shekyl-engine-core/src/outbound_label.rs:8` and
`rust/shekyl-ffi/src/lib.rs:3593` (ungated), `curve_tree_decode.rs:189,245`
(`zero_enc_label()` sentinel emission).

**CT commitment point validity — BINDING consensus rule (genesis).** Every
curve25519 point entering the CT balance equation — each `pseudoOut` and each
output commitment mask (`outPk[i].mask`) — MUST be a canonical, prime-order
(torsion-free) encoding. A non-canonical encoding or any order-8 (cofactor)
component is **rejected** (`shekyl_verify_ct_balance → INVALID_POINT`); the
balance sum is never computed over it (`decompress_point` errors before any
addition in `sum_commitments_flat`).

*Consistency, not hardening.* The inherited C++ verify path is internally
inconsistent on cofactors: the Bulletproofs+ **verifier multiplies each output
commitment `V` by 8** (`bulletproofs_plus.cc` at `ac3836de90` (line 931),
`scalarmult8(proof8_V[i], proof.V[i])` — the comment is explicit, "ensures that
all such group elements are in the prime-order subgroup"), clearing any order-8
component before the multiexp (`:965`), while the balance check
(`addKeys`/`equalKeys`) sums the **raw** points and clears nothing. A
torsion-laden `out_mask` thus passes the range proof (cofactor silently cleared)
but enters the balance sum un-cleared; and `pseudoOut`s never enter `proof.V`, so
they carry no range proof at all and nothing checks their cofactor. Shekyl
resolves the inconsistency in the one direction that makes the two agree:
canonical prime-order points everywhere. `is_torsion_free()` is therefore the
**sole** cofactor gate on `out_masks` and an **independent** gate on `pseudoOut`s
— not redundant with BP+ (which clears, not rejects) or FCMP++.

*Threat closed: transaction malleability — not value forgery.* Absent this rule a
prover adds a matched order-8 component `T` to one `pseudoOut` and one `out_mask`;
the `T`s cancel in `Σpseudo = Σmask + fee`, BP+ clears them, and the result is a
**second valid serialization of the same economic transaction with a different
tx-hash** — breaking tx-ID stability (payment tracking, double-spend-by-id).
Honest `aG + bH` construction never yields a torsion component, so the rule is
**adversarial-only**: no valid transaction is affected.

*Safe to freeze pre-genesis.* No installed base ever ran the lax C++ rule; every
node ships canonical-prime-order from block 0, so "stricter than the inherited
C++" cannot fork a network that never ran it (rule 107's split concern is between
live verifiers — there are none). The single shared verify path
(`tx_verification_utils.cpp`, mempool + block) makes the rule uniform across the
daemon. Single home: `shekyl-ct-balance::verify_ct_balance` (renamed from the
inherited `rct` token in the V3.0 ct sweep), shared by construct
(`shekyl-tx-builder`) and verify (`shekyl-archival-retention`), exposed to C++
consensus via the `shekyl_verify_ct_balance` FFI export.

**Output-point validity — BINDING consensus rule (genesis, ratified 2026-07-22).**
Every compressed curve25519 point a transaction places in the *output set* —
each output public key `O` (all tx shapes, **including coinbase**) and each
coinbase `outPk[i].mask` (non-coinbase masks are already gated by the CT rule
above) — MUST be a canonical, prime-order (torsion-free), non-identity
encoding. A non-canonical encoding, an order-8 (cofactor) component, or the
identity is **rejected at admission** (`shekyl_check_output_keys` /
`shekyl_check_commitment_masks` → `INVALID_KEY` / `INVALID_MASK`); the trivial-
mask fingerprint checks (identity, `G`, coinbase `zeroCommit(amount)` — the
confidential-coinbase leak guards previously native in
`check_commitment_mask_valid`) ride the same Rust entry point.

*Uniformity, plus a silent-skip hole closed.* This extends the commitment rule
above to the two point classes it did not reach: output public keys (the
inherited `crypto::check_key` accepts any curve point — no canonicality, no
subgroup, no identity check) and coinbase masks (`CTTypeNull` has no balance
equation, so `shekyl_verify_ct_balance` never sees them). Absent this rule, a
torsioned or identity `O` — or a torsioned coinbase mask — is accepted on-chain
but rejected by the FCMP++ leaf builder (`ed25519_point_to_selene_scalar`
decodes prime-order-only; `to_xy` has no affine form for the identity), so the
output is silently skipped from the curve tree (`blockchain_db.cpp` leaf
construction returns false → no leaf) and is permanently unspendable. That is
deterministic on every node (single shared leaf primitive) and self-inflicted
— but it is a permanent hole in the every-on-chain-output-is-a-leaf invariant.
With this rule the malformed tx never enters a block: "accepted on-chain"
implies "representable in the tree."

*Adversarial-only.* Honest output keys are torsion-free by construction
(`O = ho·G + B + y·T`, `is_torsion_free`-checked at creation in
`shekyl-crypto-pq::output`); honest masks are `zG + aH`. No valid transaction
is affected. Prompted by advisory GHSA-r675-h3pj-wj2f: the reporter's
Monero-compatibility premise does not apply (there is no Monero chain state to
cover), but the admission-vs-leaf-builder strictness gap the report surfaced is
real, and this rule closes it in the direction the tree already enforces.

*Safe to freeze pre-genesis.* Same posture as the commitment rule above: no
installed base ever ran the lax inherited check. Single home:
`shekyl-ct-balance::{check_output_keys, check_commitment_masks}` (the crate
already owning §2.3 point canonicality), exposed via the
`shekyl_check_output_keys` / `shekyl_check_commitment_masks` FFI exports; the
C++ `check_outs_valid` (`cryptonote_format_utils.cpp`, pool txs +
`prevalidate_miner_transaction` for coinbase output keys) and
`check_commitment_mask_valid` (`blockchain.cpp`) are thin marshaling shims per
`RULE_20_RUST_VS_CPP` boundary advancement — the native `crypto::check_key` /
`ct::zeroCommit` logic is retired from the admission path in the same cut.

### 2.4 Coinbase construction

| Element | Source | Disposition |
|---|---|---|
| dust / power-of-10 chunking (`decompose_amount_into_digits`) | tx_utils.cpp:155-166 | **Shed (Q2 resolved).** The block template hardcodes `max_outs = 1` (`blockchain.cpp:1900`), so the decompose-then-merge loop *always* collapses the reward to a **single output** — the chunking is already dead weight. Formalize "coinbase = exactly one output"; the genesis serializer need not represent multi-output coinbases. |

### 2.5 Genesis tx shapes + arm-mixing (F1 — the freeze obligation by-reference doesn't discharge)

A genesis freeze that admits six input arms must say **which combinations form a
valid tx** and **how the cross-cutting rules (§12 ordering/dedup, §13 auth) apply
per arm** — otherwise landing a deferred arm later silently moves a "frozen" rule,
the exact failure freezing exists to prevent. Arm-mixing **is** expected:
membership-only backing and full key-image spends share a tx and the same verifiers
(`FCMP_MEMBERSHIP_ONLY.md:254`). So the resolution is **generalize the rules across
the arm taxonomy** (not "one arm class per tx"), plus state the shapes:

| Tx shape | Inputs | ct | pqc_auths (§13) | key images (§12) | Status |
|---|---|---|---|---|---|
| **Coinbase** | `[gen]` exactly | `Null` | **none** | none | settled |
| **Spend** (the transfer) | `fcmp×(1..8)`, **≥2 outputs** | `Fcmp` | one slot per input | each input, strictly descending (§12) | settled |
| **Bond-post** | `fcmp×(funding)` + **one `bond_post`** + cover output | `Fcmp` | fcmp slots **+ the bond_post slot** (identity-key credit / `bond_spend_pk` debit, gate-4 §3.4.1:278) | the fcmp inputs only; bond_post has none | settled |
| **Emission** | `reward_emission` + membership-only backing (no ki) [± fcmp] | per plan | ML-DSA-65 (emission) + `R_O` legs in-proof (backing); **count rule refined by its PR** | fcmp inputs only; no-ki arms exempt — anti-replay = per-epoch dedup | **deferred sub-freeze** |

**Mixing rule (binding for the settled shapes):** within one tx, key-image-bearing
inputs (`fcmp`) and no-key-image inputs (`gen`/`bond_post`/emission/
membership-only) may coexist only as the table allows; §12 (ki ordering+dedup)
ranges over the **ki-bearing** subset, and §13 (auth) is **per-arm**. The
**emission** row is a deferred sub-freeze: its exact input multiset, the emission
auth count (single/dual ML-DSA), and membership-only's in-tx replay protection are
owned by `REWARD_EMISSION_VIN_PLAN.md` / `FCMP_MEMBERSHIP_ONLY.md` and **will refine
this table + §12/§13** — recorded as a forward obligation, not silently assumed.

## 3. Canonical genesis layout (post-arbitration)

Byte order, top to bottom. `V(x)` = varint (format pinned per §6 Q10); `[n]` = n
raw bytes; `vec(f)` = `V(len)` then `len ×` f.

```
Block            := BlockHeader  Transaction(miner)  V(n_tx)  n_tx×Hash[32]
BlockHeader      := V(major) V(minor) V(timestamp) prev[32] nonce(u32 LE) curve_tree_root[32] section_root[32]
Transaction      := V(version=3)  TxPrefix  Ct        # genesis version=3 (Q12: deliberate keep; V4 = future lattice-only)
TxPrefix         := V(unlock_time)  vec(Input)  vec(Output)  V(extra_len) extra[extra_len]
Input            := tag(1) ...        # 00 gen | 01 fcmp | 03 bond_post  (02 unassigned; + deferred 04 reward_emission, membership-only — §2.5; stake_claim shed; bond_post = JoinMarket-only)
Output           := V(amount) tag(1) ...   # 00 tagged_key — sole genesis output (staked_key + plain key shed; view_tag mandatory)
Ct               := ct_type(1) ...          # 00 Null (coinbase) | 01 Fcmp (spend)
  if Null  (coinbase, exactly one output):  enc_amounts[1×9]  enc_labels[1×9]  outPk[1×32]
  if Fcmp  (spend):     V(fee) referenceBlock[32] enc_amounts[nout×9] enc_labels[nout×9] outPk[nout×32]
                        PqcAuths  Prunable
PqcAuths         := nvin × { auth_version(1) scheme_id(1) flags(u16 LE) vec(u8) vec(u8) }   # EOF-tolerant (pruned form omits)
Prunable         := V(nbp) nbp×BpPlus  V(tree_depth) V(proof_len) fcmp[proof_len]  pseudoOuts[n_spend×32]
```

`BpPlus` and `fcmp[proof_len]` interiors are genesis-frozen but defined in the
crypto crates, **not opaque** — see §6 Q6. `txin_fcmp` body and the archival-arm
bodies are in §2; full byte tables land in Round 1 once the OPEN items resolve.

## 4. Architecture of the clean crate

- **Scope (Q5 resolved): owns block + header + PoW hashing-blob + tx.** The
  header is the same genesis-freeze class as the tx; the block embeds the miner tx
  inline (block serialization already depends on tx serialization → one crate, no
  seam); and the PoW hashing-blob (which header bytes feed RandomX, in what order)
  is a cross-platform bit-determinism invariant tightly coupled to header
  serialization, so splitting invites drift. **Clean boundary:** this crate
  produces the canonical hashing blob; `shekyl-pow-randomx` consumes it and
  computes the hash (the RandomX computation stays put).
- **One unified `Input` / `Output` enum** — Shekyl arms only; the archival arms
  (`bond_post`) are folded in here, not split across
  `shekyl-archival-retention` (which keeps the *semantic* types; the **wire**
  encoding is owned here). This closes the bond-post parse gap.
- **No `Pruned`/`NotPruned` generic, but no `Option<prunable>` footgun either.**
  Honest parse result `Transaction { prunable: Option<Prunable>, .. }`; plus a
  typed view `into_full() -> Result<FullTransaction, PrunedError>` where
  `FullTransaction` *guarantees* `prunable` present. Consensus code that requires
  a full tx takes `FullTransaction`, so "pruned tx where full required" is
  unrepresentable at the one boundary it matters — without threading a generic
  through every consumer.
- **Explicit `Ct { base, pqc_auths, prunable }`** matching §2.3 — `referenceBlock`
  in `base`, `curve_trees_tree_depth` in `prunable`, `pqc_auths` tx-level — fixing
  the three misplacements in the current `shekyl-oxide` model.
- **Migration:** the ~58 consumer sites in `shekyl-tx-builder`, `shekyl-scanner`,
  `shekyl-engine-core`, `shekyl-ffi`, `shekyl-cli` move off
  `shekyl_oxide::{block,transaction}`. `shekyl-oxide`'s block/tx modules are
  deleted; its crypto primitives stay. **Sequence the delete to not collide with
  in-flight wallet-rewrite work** in `shekyl-engine-core`/`shekyl-scanner` (§8).

## 5. Gate-(c) C++ oracle changes (deliberate, pre-genesis)

These are **genesis-format definition**, not "patching C++" — they *remove*
inherited cruft ([`60-no-monero-legacy`]) so the oracle emits the arbitrated
format:

**Status (2026-06-21):** item 2 (the dense renumber) **landed** via PR #168 — with
the dead arms *parked* at `0xf0+` rather than type-removed, so item 1 stays open.
Items 1, 3, 4 remain, each its own atomic-flip cut.

1. Remove the dead/shed arms from `txin_v`/`tx_out` + the `VARIANT_TAG` lists:
   `txin_to_script`/`txin_to_scripthash`/`txout_to_script`/`txout_to_scripthash`
   (CryptoNote), plain `txout_to_key` (Q3), and **`txout_to_staked_key` +
   `txin_stake_claim`** (Q11 — cleartext staking retired; genesis uses the `P`
   model). The archival arm (`bond_post`) stays (frozen, single wave).
2. **✅ LANDED (PR #168) — Renumber the surviving tags to the §2.0 dense scheme** —
   input/output variant tags + the ct type enum (`Null=0x00`, `Fcmp=0x01`). One
   pervasive atomic flip (C++ `VARIANT_TAG` values + Rust + the 3-net genesis
   re-pin), so the corpus re-pins on the post-renumber bytes. Dead arms parked at
   `0xf0+` (their full type-removal is item 1, deferred).
3. Reshape `txin_to_key` → `txin_fcmp`, drop `key_offsets` (pending Q1).
4. Remove the `decompose_amount_into_digits` machinery — `max_outs=1` already
   forces a single coinbase output (Q2 resolved), so the decomposition is dead
   code; formalize the single-output invariant.
(Tx `version` stays `3` — Q12 resolved keep-with-reason, no gate-(c) change.)

Each lands as its own change with C++ + Rust + a locked vector, byte-identity
re-verified against the *new* oracle. Until a given cut lands, the corpus pins
the pre-cut bytes; the cut flips both sides together (§7 atomic-flip).

## 6. Freeze-gate list (resolve before Round 1)

Format: **ID — item.** *(status)* disposition / what's needed.

- **Q1 — `txin_fcmp` minimal fields.** *(RESOLVED at source)* Consensus *requires*
  `key_offsets` empty for FCMP++ inputs (`blockchain.cpp:3706-3721`), and `amount`
  is `0`/unused (membership via `shekyl_fcmp_verify` / curve tree, not the ring
  path). Genesis `txin_fcmp` = `k_image[32]` only. A spend blob is still useful as
  a positive-corpus item but is no longer a design blocker.
- **Q2 — coinbase output count.** *(RESOLVED)* `max_outs=1` (`blockchain.cpp:1900`)
  always collapses the reward to **one** output; shed the decompose machinery and
  formalize single-output (§2.4, §5).
- **Q3 — `txout_to_key`(0x2) producer.** *(RESOLVED → shed)* No genesis producer:
  coinbase + the Rust tx-builder (`wire.rs:94-98`) emit tagged_key; the only
  `txout_to_key` site is legacy `wallet2.cpp:13220` (synthetic-local, retiring).
  **`view_tag` becomes mandatory** (§2.2).
- **Q4 — archival arm finality.** *(RESOLVED → single-wave freeze)* The archival
  arms (`serve_credit` 0x02, `bond_post` 0x03) are **frozen with the rest**
  (**reopened 2026-11-10 under rule 21:** `serve_credit` is deleted, `SO-D12` 4b,
  and `0x02` is unassigned, §9.10) — their
  wire fields are final per gate-4 §3 + the certify_draw work (#165), no WIP
  markers in the wire source. **Reopen clause (rule-21):** if testnet reveals a
  needed change it lands then (pre-genesis = free). `bond_post` is
  **JoinMarket-only at genesis** (today each verify arm refuses the other
  kinds — `PostKindNotJoinMarket`, `PostKindNotRelease`,
  `PostKindNotReinstate`,
  `rust/shekyl-archival-retention/src/bond_post.rs:29-30`, `:51-52`, `:73-74`;
  the JoinMarket arm is `verify_join_market_bond_post`, `:225-231` — where
  this clause had cited a single genesis-era `post_kind` gate at `:44`;
  Reinstate/Release/HoldingsUpdate are post-genesis) *[records-was at Q4's
  resolution: Release and Reinstate verify arms have since landed, and
  `HoldingsUpdate` was REJECTED 2026-09-20 — `from_u8(3)` is
  `InvalidPostKind`, so byte 3 is refused, not deferred]*. The still-moving parts
  (cover-entropy `shekyl-standoff` draw; bond magnitude/duration) are **off-wire**
  (cover = a confidential output; magnitude/duration = constants that fill
  `bonded_total`/`bond_credit`), so they don't touch the bytes. *(Collapses the
  earlier two-wave split — there is no separate Wave 2.)*
- **Q5 — crate scope.** *(RESOLVED → yes)* Own block header + PoW hashing-blob +
  tx; `shekyl-pow-randomx` consumes the blob. Rename the crate (it's more than
  "tx-wire"); see §1/§4.
- **Q6 — proof / Bp+ canonical-serialization coverage.** *(RESOLVED → freeze by
  reference; **re-vetted 2026-12-08 on the canonical-encoding refusal** (#1715), on
  2026-12-07 on `EdwardsPoint`'s private field (#1652), on 2026-12-06 on crypto-bigint 0.5's
  removal (#1632) and on serai's crates going first-party (#1631), on 2026-12-04 on the
  first-party crates (the first-party round: the vendored crates moved and renamed, the pin
  retired), on 2026-11-29 on pin `100473a166` (the
  merge of fork PR #13, the divisor's degree bound from one source and its refusals typed), on 2026-11-28 on
  `dcde0df05c` (fork PR #12, six of upstream's 2026-11-26 commits and the divisor
  calculator's off-curve evaluation points), on 2026-11-23 on `c753b3475f` (the merge of fork PR #10,
  after #9), on 2026-11-21 on `4ea2c03215` (fork PR #8), and before it on 2026-09-29 on `2485a176` (merged into the fork as
  `3378433c`, with an identical crypto tree), earlier that day on `a08001f14c` and
  on 2026-06-25 on `2753111c50`)* The wire layer
  length-prefixes the FCMP++ proof as **opaque bytes** (`shekyl-wire`
  `Prunable::write`: `V(proof_len) ‖ fcmp_proof`) and writes the Bp+ by its fixed
  fields (`BpPlus`: `a‖a1‖b‖r1‖s1‖d1‖V(|L|)·L‖V(|R|)·R`); the canonical *interiors*
  are defined in `rust/shekyl-fcmp-membership/src/lib.rs` (FCMP++) and
  `rust/shekyl-bulletproofs/src/lib.rs` (Bp+). Round 1 cites
  these + the pinned commit as part of the freeze. *(Bp+ path updated by the
  un-vendor slice-2 relocate — `fcmp/bulletproofs` → first-party `shekyl-bulletproofs`;
  the freeze is anchored by content + pin, so the move is a label change only.)* **Cross-link stands:** these
  kept-vendored crates carry genesis-frozen *format*, raising the bar on the
  crypto-crate triage.

  **Re-vet (2026-06-25, after the #181 crypto re-pin).** The re-baseline to the
  upstream `fcmp++` tip carried two genesis-relevant proof corrections sitting above
  the old pin `3933664` — the `ni = 2+2*(c/2) → 2+2*c` proof-sizing fix and the IETF
  constant-`c` alignment — so the freeze now binds the **fixed** structure at
  `UPSTREAM_MONERO_OXIDE_COMMIT = 2753111c50`, never the buggy pre-fix one. The freeze
  **holds**, verified three ways: (a) the wire framing is **opaque / structural** —
  `Prunable::write` length-prefixes the proof and writes the Bp+ by fixed fields, so
  the `ni`/`c` change moves the proof's *content and length*, not its *serialization*;
  (b) `proof_len == proof_size(nvin, tree_depth)` for the new structure — the engine's
  `FCMP_PROOF_SIZE_KAT` was regenerated against the fixed proof (`0dcef1081`) and
  `kat_fcmp_proof_size_depth1_row` matches it to the **real** `sign_transaction` proof;
  (c) the `fcmps` proof self-consistency suite is green on the new pin (7/7). Q6 is
  **frozen on `2753111c50`**.

  **Re-vet (2026-09-29, pin `2753111c50` → `a08001f14c`, shekyl-core #911).** The
  re-vendor took four upstream crypto commits (`76399e58`, `b4dd1c99`, `31c26d96`,
  `77788c36`) and left the frozen interiors alone: `rust/shekyl-oxide/crypto/fcmps/`
  is byte-identical to `dev` (Shekyl's PL-D3 crate is not mirrored from the fork —
  `SHEKYL_OXIDE_VENDORING.md` §"What the pin covers"), and the Bp+ interior is
  first-party `shekyl-bulletproofs`, untouched. What did change is refusal-only: the
  Bulletproofs statement rejects an unconstrained Pedersen commitment
  (`DidNotConstrainCommitment`), the inner-product witness rejects a non-power-of-two
  length, `Generators::new` rejects a duplicated `g`, and Helios/Selene `from_bytes`
  rejects the sign-set encoding of the identity. None of these alters what an honest
  prover emits or how it is framed, so the proof's content, length, and serialization
  are unchanged. Verified: `kat_fcmp_proof_size_depth1_row` (engine-core) still matches
  `FCMP_PROOF_SIZE_KAT`, and `cargo test --locked -p shekyl-fcmp` is green (79/79).
  The freeze **holds** at `a08001f14c`.

  **Re-vet (2026-09-29, pin `a08001f14c` → `2485a176`, shekyl-core #911).**
  The Pedersen isolation gate now combines duplicate terms before it decides, so
  `V(i) + V(i)` and `2·V(i)` are one row. Shekyl's FCMP statement passes an empty
  `V`, so accepting the concatenated shape does not change a membership proof.
  Helios/Selene `to_bytes` clears the sign bit for every `x == 0` representative;
  `recover_y(0)` is still `None`, so an honest on-curve point never takes that
  path. `fcmps` and the Bp+ interior are untouched. Verified:
  `kat_fcmp_proof_size_depth1_row` (engine-core) still matches
  `FCMP_PROOF_SIZE_KAT`, and `cargo test --locked -p shekyl-fcmp` is green
  (81 passed, 1 ignored). The freeze **holds** at `2485a176`.

  **Re-vet (2026-11-21, pin `3378433c` → `4ea2c03215`, shekyl-core #1497).**
  The prover's multiexp moves from 0.4.2 to 0.5.2, which selects table entries
  and buckets in constant time instead of indexing them by secret scalar bits.
  The crypto tree's diff is dependency selection and one generic bound:
  `generalized-bulletproofs` and `fcmps` take multiexp 0.5 (MSRV 1.81, with the
  two gadget crates above them), and `fcmps` bounds `VectorCommitmentTape::commit`'s
  group by `ConditionallySelectable`. No serialization, proof structure or
  transcript changes; a multiexp's result is the same group element either way, so
  an honest prover emits the same bytes at the same lengths. The Bp+ interior is
  `shekyl-bulletproofs`, untouched. Verified on a build VM at `47cb7acca4` (the
  gadget crates' MSRV line since is a manifest-only change):
  `kat_fcmp_proof_size_depth1_row` (engine-core) still matches
  `FCMP_PROOF_SIZE_KAT`, and the workspace suite is green, `shekyl-fcmp` 112
  passed and `shekyl-fcmp-proofs` 20 passed (9 566 passed in all). The freeze
  **holds** at `4ea2c03215`.

  **Re-vet (2026-11-23, pin `4ea2c03215` → `c753b3475f`, fork PRs #9 and #10).**
  `generalized-bulletproofs` is made correct in every build: the inner-product
  prover takes no opening point (it folded one and never read it), vector
  lengths are checked in every build, and the arithmetic-circuit prover is
  formed from commitments computed from their openings, checking every length
  and constraint in every build; `circuit-abstraction` gains prover and verifier
  roles, and `fcmps` commits its tape's openings once. None of it reaches the
  wire: the transcript never took the opening point, a commitment computed from
  its opening is the point the tape computed (a branch's zero padding commits
  to nothing), and the verifier is unchanged. Proof bytes are pinned:
  `a_seeded_proof_is_pinned_byte_for_byte` (shekyl-fcmp, new) holds the
  keccak256 of a seeded depth-1 proof and its pseudo-outs, computed at
  `4ea2c03215` and equal at `c753b3475f`; the seeded signer's FCMP++ proof,
  Bp+ and pseudo-outs were byte-identical at 1/1, 2/3, 8/4 and 2/24
  inputs/depth. #10 makes the constraint evaluator's row sum statically dispatched,
  the same values in the same order. The freeze **holds** at `c753b3475f`.

  **Re-vet (2026-11-28, pin `c753b3475f` → `dcde0df05c`, fork PR #12).** The
  fork takes six of upstream `fcmp++`'s eight commits of 2026-11-26: the blind
  constructors return `Option`, blinds are single-use, `Poly` is rewritten and
  the SAL multisig zeroizes. It keeps the evaluation-form divisor calculator,
  which now evaluates at points that are the x coordinate of no curve point. The
  divisor is a prover witness, and a normalized divisor is unique: the
  calculator produces the same one, which the tape writes within the same
  degree bounds. The verifier computes none, and the circuit, its gadgets and
  the transcript are unchanged. Proof bytes are pinned, and
  `a_seeded_proof_is_pinned_byte_for_byte` (shekyl-fcmp) passes unchanged at the
  new pin. The freeze **holds** at `dcde0df05c`.

  **Re-vet (2026-11-29, pin `dcde0df05c` → `100473a166`, fork PR #13).** The
  divisor's degree bound has one source, which sizes the interpolator and trims
  the divisor to the same lengths as before; the trim now refuses a non-zero
  coefficient past the bound in every build, where it dropped it in release. A
  refused divisor names its cause, and the prover reports a divisor that could
  not be built as a fault apart from one that cannot be normalized. The divisor
  is unchanged, and so are the tape, the circuit, the transcript and the
  verifier. `a_seeded_proof_is_pinned_byte_for_byte` (shekyl-fcmp) passes
  unchanged at the new pin. The freeze **holds** at `100473a166`.

  **Re-vet (2026-12-04, the first-party round).** The vendored crates leave the vendored
  set: they move under `rust/` as `shekyl-gbp`, `shekyl-gbp-circuit`, `shekyl-ec-gadgets`,
  `shekyl-ec-divisors` and `shekyl-fcmp-membership`, and the pin and content manifest are
  retired for an upstream watch. Their code changes are imports renamed, provenance
  comments, one doc comment, and in Shekyl's PL-D3 code a type alias for a type it already
  used and two test calls; no interior of the proof, the tape, the circuit or the Bp+
  changes. `a_seeded_proof_is_pinned_byte_for_byte` (shekyl-fcmp) passes unchanged. The
  freeze **holds**, anchored from here on by the interiors' content and that digest rather
  than by a vendored pin.

  Each re-vet below ran `a_seeded_proof_is_pinned_byte_for_byte` (shekyl-fcmp) on
  2026-12-11 at its PR's merge commit. It passed at all four, against the same
  `PINNED_DIGEST`.

  **Re-vet (2026-12-06, serai's crypto crates go first-party, shekyl-core #1631, merge
  `e2f247278d`).** serai's nine crypto crates move into the workspace from their published
  sources:
  - `modular-frost` → `shekyl-frost`, `schnorr-signatures` → `shekyl-schnorr`;
  - `dkg`, `dkg-dealer`, `dkg-recovery` → `shekyl-dkg`, `shekyl-dkg-dealer`,
    `shekyl-dkg-recovery`;
  - `multiexp` → `shekyl-multiexp`, `dalek-ff-group` 0.5.0 → `shekyl-ed25519`,
    `ciphersuite` → `shekyl-ciphersuite`, `flexible-transcript` → `shekyl-transcript`.

  The proof's Ed25519 group and its multiexp are among them. Its transcript is not: the
  membership proof takes `shekyl-gbp`'s own (`shekyl_gbp::transcript`), and
  `shekyl-transcript` serves the FROST multisig path, which the pinned proof does not run.
  `dalek-ff-group` 0.4.6 leaves the graph. Release `shekyld` and `shekyl-cli` were
  compared function by function before the move (`a69f0f694b`) and after it
  (`f67820cd20`): every function of the nine crates is identical. The fixes the review
  made after that comparison change no value the proof carries. `hash_to_F` now hashes
  its domain and data as one stream, which gives the same digest; the other fixes are
  refusals and tests on the DKG and dealer paths. The pinned proof passes unchanged at
  the merge. The freeze **holds**.

  **Re-vet (2026-12-06, crypto-bigint 0.5 removed, CA-1, shekyl-core #1632, merge
  `a4c32906b1`).** The fields are reimplemented:
  - `Field25519` runs on fiat-crypto's `curve25519_64` arithmetic, with selects and masks
    through `shekyl-ct-barrier`;
  - `HelioseleneField` runs on its own `u64` limbs, with the verified reductions' logic
    unchanged;
  - the public curve constants become field literals.

  A field element's canonical encoding is what the proof carries, so the evidence is
  equality of values. `tests/field-equivalence/` compares each new field, by canonical
  encoding, against the code it replaces: `dalek-ff-group` 0.5.0, `shekyl-helioselene`
  at `a77fbb4af8`, and crypto-bigint 0.5. It covers 1,000,000 random inputs per
  operation, every edge value, and the Helios and Selene point operations. Run on
  2026-12-11 at the merge, its 36 tests passed and none failed.
  The pinned proof passes unchanged at the merge. The freeze **holds**.

  **Re-vet (2026-12-07, `EdwardsPoint`'s field made private, shekyl-core #1652, merge
  `027221ae15`).** This is a change of types only:
  - the wrapper's inner dalek point becomes private;
  - code outside the crate builds a point through named constructors;
  - the generators become wrapper statics.

  No value changes, and no operation on one. In the release binaries, at `3ef0bce236`
  against its `dev` parent `736a8eacc3`, every function of the serai-derived crates is
  identical. One comparison does differ: the CEN-I4 lane compared the merge against its
  first parent `8dbc70aef2` and found six `shekyl_gbp` transcript functions one
  instruction shorter each. So the anchor here is the digest, not identical machine code.
  The pinned proof passes unchanged at the merge. The freeze **holds**.

  **Re-vet (2026-12-08, every non-canonical Ed25519 encoding refused, shekyl-core #1715,
  merge `163de5878a`).** This change only refuses.
  `shekyl_ed25519::EdwardsPoint::from_bytes` refuses every non-canonical encoding. Before
  it, three were accepted, all encoding the identity: `y = p + 1` with either sign bit,
  and `y = 1` with the sign bit set. Every consensus path that reads untrusted bytes
  already refused those three, so what consensus accepts is unchanged, and no valid
  proof's bytes change. In the release binaries every function but `from_bytes` is
  identical: 18,290 in `shekyld`, 16,290 in `shekyl-cli` and 14,055 in
  `shekyl-wallet-rpc`. The pinned proof passes unchanged at the merge. The freeze
  **holds**.
- **Q7 — tag-numbering decision.** *(RESOLVED → clean dense renumber)* Monero is a
  proven *pattern*, not a *basis*: tags renumbered to the §2.0 dense scheme
  (inputs `0x00`–`0x04`, outputs `0x00`–`0x01`, ct `Null=0x00`/`Fcmp=0x01`); dead
  arms gone from the tag space, not held as holes. Top-level `transaction=0xcc` /
  `block=0xbb` (basic.h:862-863) confirmed **not on any consensus-wire surface**,
  so no decision needed. Lands as a gate-(c) atomic flip (§5).
- **Q8 — `enc_label` indistinguishability invariant.** *(RESOLVED → §2.3)*
  Recorded as a binding serializer rule (fixed-size every output, real-or-zero,
  never elided). Listed here so the freeze gate carries it.
- **Q9 — `view_tag` rationale.** *(RESOLVED → §2.2)* Ratify w/ recorded
  rationale (X25519 scan prefilter; accepted 1-byte scan-correlation cost).
- **Q10 — varint format.** *(RESOLVED — pinned)* LEB128-style little-endian
  base-128 varint — 7 data bits/byte, MSB = continuation, **canonical** (no
  redundant trailing-zero byte; over-long encodings rejected) — as implemented in
  `rust/shekyl-wire/src/varint.rs` (`read_varint`/`write_varint`), the canonical
  genesis serializer (byte-identical to the relocated `shekyl-curve-io` varint).
  This is the `V(x)` of §3; non-canonical varints are a negative-corpus reject
  case (§7).
- **Q11 — staked amount vs cover model.** *(RESOLVED → public floor + cover + `P`;
  merged into Q4)* Cleartext `txout_to_staked_key` + `txin_stake_claim` are shed,
  but genesis staking is **not** amount-less on the wire: the `bond_post` arm
  carries a **public bond floor** (`bonded_total == bond_credit ==
  bond_floor`, `==` not `≥`), necessarily clear because consensus must verify the
  bond meets the floor. Privacy is **`P` dissociation + cover**, not a hidden
  floor: the principal sends `bond_floor + cover`; the `cover` is a confidential
  change-to-`P` output, so correlating a known principal spend to the public post
  requires guessing it (`ARCHIVAL_BOND_REQUEST_2C2B_PLAN.md` §SP-2.d:471-516). `==`
  closes the over-bond Sybil fingerprint (`PHASE_2B_FSM_RETOOL.md admission shape`). The
  cover is ordinary CT (no wire field) → **no impact on the spend surface**; the
  `bond_post` floor is frozen with Q4 (single wave). *(Corrects an earlier "no
  public amount" framing.)*
- **Q12 — transaction version value.** *(RESOLVED → keep `3`, deliberately)*
  Applying Q7 ("choose, don't inherit-by-default") lands on **keep `version = 3`** —
  the *opposite* of the tag renumber, because the number `3` carries real Shekyl
  meaning. It is the established genesis version across `CURRENT_TRANSACTION_VERSION`
  (`cryptonote_config.h` at `ac3836de90` (line 48)), the binaries, and the docs (incl.
  `docs/VERSIONING.md`), and it slots into the canonical **V3-genesis → V4
  lattice-only** roadmap (`00-mission.mdc:19`), where the fully-PQC future is `4`.
  Keeping `3` also makes it unambiguous in C++ review that *Shekyl's v3 is not
  Monero's v1* (CryptoNote). Tags renumbered because their values were meaningless
  to Shekyl; `version` stays `3` because its value is load-bearing. **No gate-(c)
  change.**
- **Q13 — `view_tag` scan-time conformance (F2).** *(RESOLVED — switch was already
  implemented; pinned scan-time KAT landed)* §2.2 freezes `view_tag` as
  **ML-KEM-derived** (FA-6 §4.2: `derive_view_tag_prefilter`, HKDF-SHA512 over
  `ml_kem_ss`, `derivation.rs:263`). **Both sides already compute it that way** — the
  builder in `construct_output` (`output.rs:193`; the `derive_view_tag_prefilter`
  call at `:278`) and the scanner in `scan_output_recover_with_ml_kem_dk`
  (`output.rs:811`) → `ml_kem_decap_prefilter_with_parsed_dk` (`output.rs:523`),
  reached from `scan.rs`. The earlier "live scanner + builder still on the old
  X25519/keccak path" reading was **stale**: that `shared_key.rs` path was *dead code*
  (no live caller) and is **deleted**; FA-6's own re-audit recorded the switch
  "Verified — re-keyed" (2026-06-07). **Gate (a) done.** A genesis `view_tag` frozen
  on the new derivation against a scanner on the old one would make **every output
  silently fail to scan** while the §7 byte-corpus round-trips clean — so **gate (b)
  done** too: a pinned **scan-time KAT** (`shekyl-crypto-pq/tests/scan_output_kat.rs`
  + `docs/test_vectors/PQC_SCAN_OUTPUT_KAT.json`) re-runs `construct_output` against a
  *captured* output (byte-identical, `view_tag` included) and re-runs the scanner's
  decap-from-ciphertext + recover, asserting the committed amount + spend pubkey. It
  is drift-validated (perturbing the HKDF salt/label fails it), catching exactly the
  silent-scan failure wire byte-identity cannot.

## 7. Differential methodology (extends CONSENSUS_PORT_SEQUENCE §3)

- **Positive corpus:** raw daemon blobs (coinbase ✓ captured; spend, staked,
  multi-tx, each archival vin) → `read` then `write` == arbitrated bytes.
- **Negative/boundary corpus:** a structured fuzzer + hand-built cases — the
  EOF-tolerant `pqc_auths` boundary (truncation before/at/into prunable; partial
  length prefix), shed-tag rejection (a `0x00`/`0x01` input must be **rejected**
  by both impls post-cut), over-long PQC blobs, non-canonical varints — gate =
  **identical accept/reject**, not round-trip.
- **Atomic-flip awareness (gate-(c) window).** Each shed/reshape cut lands in C++
  and Rust together. *Before* a cut, C++ still accepts the old form; *after*, both
  reject it. The differential gate must **track which side of each cut it is on**
  and never assert "Rust rejects" against a "C++ accepts" oracle during the
  window — same discipline as tracking the layout flip.
- **The spec is the freeze; the corpus exercises it; the test proves conformance
  to the written layout** — not to an unreadable pile of blobs.

## 8. Sequencing

1. Round 0 → **approved**; Round 1 → **spec-grounded, ratification pending** — the
   §9–§14 tables stand for the inherited surface; the header's obligations (F1–F6:
   impl catch-up incl. the FA-6 `view_tag` switch, the §2.5 arm taxonomy, the §2.1
   deferred sub-freezes, corpus + scan-KAT) gate ratification.
2. **Implementation** (next): rebase the worktree onto current `dev` + relocate
   Decision-4 to the slice-2 plan; capture a spend blob + the archival-arm blobs as
   positive-corpus items. *(The two "blockers" are **not** a discrete pre-step —
   `bond_spend_pk`'s wire surfacing lands in the clean crate (step 3); the FA-6
   `view_tag` switch is **already done** (Q13 resolved — scan-KAT landed). Don't patch
   the to-be-retired `bond_wire.rs`.)*
3. Stand up the clean crate to the spec-grounded layout (**incl. `bond_spend_pk` per
   §9.11 — derivation already done, this is the wire encoding**); positive +
   **negative** corpus green vs the (gate-(c)-adjusted) oracle (incl. the §12
   canonical-form rejects). *(The **§6 Q13 scan-time `view_tag` KAT** is already
   landed — `shekyl-crypto-pq/tests/scan_output_kat.rs`; wire byte-identity alone
   cannot catch a derivation mismatch.)*
4. Migrate the ~58 consumers (the scanner's FA-6 ML-KEM `view_tag` switch + the Q13
   scan-KAT are **already done** — this step is the block/tx *type* migration; 2d-1
   P-scan needs this scanner regardless); delete `shekyl-oxide` block/tx —
   **sequenced to avoid colliding with in-flight wallet-rewrite work**.
   - **Scanner / refresh slice — landed 2026-06-23** (`feat/scan-refresh-wire-migration`).
     `ScannableBlock` is now a `shekyl-wire`-typed struct owned by `shekyl-scanner`
     (`block` / `transactions` / `first_output_index`); the engine fetches it natively
     through `DaemonEngine::fetch_scannable_block` (`engine/block_fetch.rs`, over the
     `shekyl-wire` parse), and `scan.rs` / `curve_tree_decode.rs` consume the wire
     types directly. This is the slice that fixes the coinbase `Null` committed-base
     drop which made live blocks fail `RpcError::InvalidNode("invalid block")` (regtest
     acceptance gate: `e2e_refresh_scans_coinbase_balance`). The now-dead `shekyl-rpc`
     `ScannableBlock` + `get_scannable_block*` surface is deleted.
   - **Remaining:** the `shekyl-tx-builder` spend-encode slice (the
     [`FCMP_SPEND_SIGNING_PREIMAGE.md`](FCMP_SPEND_SIGNING_PREIMAGE.md) cutover) and the
     final `shekyl-oxide` block/tx deletion (`shekyl-scanner` still imports the
     `Timelock` / `StakingMeta` domain types from `shekyl-oxide::transaction`).
5. Land gate-(c) C++ cuts (each its own consensus change, atomic-flip): **tag
   renumber ✅ (PR #168)**; then `txin_fcmp` reshape, shed dead/staking arms,
   single-output coinbase, exact-consumption + exact-proof-length, reward-zone
   de-gating (all pending).

Off-doc handoffs: the reward-zone *value* → economics (§14.3 has the sized
starting number); RandomX v2 epoch/lag → `shekyl-pow-randomx` at the Stage-3
cutover (deliberate-by-construction, our fork).

---

# Round 1 — Wave-1 freeze (byte tables + bounds + hashes + reject rules)

**Status:** Round-1 **spec-grounded, ratification pending** (per the header's F1–F6
obligations) — **not yet frozen**. A genesis freeze is not just byte order — it is
also the **bounds**, the **hashes**, and the **canonical-form/reject rules**, each
of which freezes identically. The tables below are **C++-oracle-validated for the
inherited surface** and **spec-grounded for the Shekyl-native additions** (§9.6a /
§9.10 / §9.11 / the §13 per-arm rules). All source-confirmed at `dev`. Integers
little-endian; `V(x)` = canonical varint (§6 Q10); `cn_fast_hash` = keccak-256.

## 9. Wave-1 byte layout (spec-grounded)

Genesis tags per §2.0. *(The C++ oracle still emits pre-renumber tag values until
the gate-(c) flip lands, §5; the captured corpus in `src/tests/vectors/` reflects
pre-renumber tags until recapture.)*

**9.1 BlockHeader** — `V(major) · V(minor) · V(timestamp) · prev[32] · nonce(u32 LE) · curve_tree_root[32] · section_root[32]`; genesis `major=1, minor=0` (§13). (`section_root` is the root over the block's bundle section, `ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.3, `SCS-P34`; a block that admits no bundle, genesis included, commits to `empty_section_root()`, the root of the empty section — **not** `null_hash`.)
**9.2 Block** — `BlockHeader · Transaction(miner) · V(n_tx) · n_tx×Hash[32]`.
**9.3 Transaction** — `V(version=3) · TxPrefix · Ct`.
**9.4 TxPrefix** — `V(unlock_time) · vec(Input) · vec(Output) · V(extra_len) · extra[extra_len]`.
**9.5 Inputs** — `gen 0x00`: `tag(1) · V(height)`. `fcmp 0x01`: `tag(1) · key_image[32]` (no `amount`/`key_offsets`, Q1).
**9.6 Outputs** — `tagged_key 0x00` (sole type): `V(amount) · tag(1) · key[32] · view_tag(1)` (amount cleartext for coinbase, `0` for confidential spend outputs).
**9.6a `tx_extra` PQC fields** (inside `extra` of §9.4 — genesis-pinned internal structure, not opaque; FA-6 / POST_QUANTUM_CRYPTOGRAPHY / CT2 §3.1):
- **`0x06` KEM ciphertext** — ~~**per output**: `varint(len) · x25519_eph[32] · ML-KEM-768 ct[1088]` (≈1120 B each)~~ **Refuted 2026-09-05** (ruled by Rick; refuted, not superseded — the struck sentence stays as the record of what the spec claimed): both implementations emit and read **one field per transaction** — C++ `construct_miner_tx` / `construct_tx_with_tx_key` build a single `tx_extra_pqc_kem_ciphertext` reserving `n_outputs · HYBRID_KEM_CT_BYTES` (`cryptonote_tx_utils.cpp:197`, `:498` at the 2026-09-05 era; the C++ builders were deleted with the C++ chain in DRS-X); Rust reads one blob (`rust/shekyl-wire/src/tx_extra/mod.rs:220`, `read_blob`) that `pqc_kem_per_output` splits. **Corrected — per tx:** `varint(len) · (x25519_eph[32] · ML-KEM-768 ct[1088]) × n_outputs` in vout order, self-describing on the wire, and **consensus requires** `len == 1120·n_outputs` (n from `vout`): exactly one field when `n > 0`, none when `n == 0` (CEN-I19; a short or missing field leaves the recipient unable to ever see or spend the payment, which a relay-only rule would still let a miner commit).
- **`0x07` PQC leaf entries** — **per tx**: `(CM[32] ‖ record[32]) × n_outputs` concatenated in vout order (`CM = H_ℓ(hybrid_pk)·G_k + r·J`, the leaf commitment whose x-coordinate is the leaf's 4th scalar; `record = cSHAKE256(hybrid_pk ‖ r_h)` — `PL-D3` / `PL-D3a`, 2026-09-14, superseding the former 32-byte `h_pqc = Blake2b(hybrid_pk)` entry; every `CM` must be a canonical prime-order non-identity point at admission); ~~**not self-describing** — consensus parses `32·n_outputs` (n from `vout`)~~ **Refuted 2026-09-05** (ruled by Rick; refuted, not superseded): both serializers length-prefix the field — C++ `FIELD(blob)` on `std::string` writes `varint(size)` then the bytes and reads under a `remaining_bytes()` bound (`src/serialization/string.h` at `ac3836de90` (lines 36–40)); Rust `read_blob_bounded` (`rust/shekyl-wire/src/tx_extra/mod.rs:227-236`). **Corrected:** `varint(len) · h_pqc[32] × n_outputs`, self-describing on the wire, and **consensus requires** `len == 32·n_outputs`: exactly one field when `n > 0`, none when `n == 0` (CEN-I19; the field is the fourth scalar of every leaf these outputs become, so a short or missing field used to be zero-filled into the tree). Feeds the curve-tree leaf `{O.x, I.x, C.x, h_pqc}`.
- **Genesis tag set** (2026-09-07; `0x05` REJECTED and `0x08` RESERVED 2026-09-22, PR #825) — `extra` admits exactly `0x00` padding, `0x01` tx pubkey, `0x02` nonce, `0x04` additional pubkeys, `0x06`/`0x07` above, `0x0C` the coinbase's draw commitment, `0x0D` the multisig entries (`PQC_MULTISIG.md` §7.4; at most one field, under CEN-I19's multisig clause). **One codec** (2026-09-23, `TX_EXTRA_RUST_CUTOVER.md`): `shekyl-wire`'s `tx_extra` parses and builds every `extra`; the C++ daemon calls it over the FFI and never parses one itself, which is what lets `validate_context_free_pruned` and admission refuse an unparseable `extra` with the same verdict. The inherited `0x03` merge-mining and `0xDE` minergate tags are **deleted** (rule 60); their byte values, `0x05`'s, `0x08`'s and those of the never-produced `0x09` (view-tag hints) and `0x0A` (spend-auth pubkeys) stay retired so a future tag cannot reuse a meaning older software would parse differently. An unknown tag makes the whole blob unparseable — `tx_extra` has no generic skip.
- **9.6b Coinbase extra grammar** (consensus, `TXE-Q6′` ruled 2026-09-23; census `CEN-I20`) — a coinbase's `extra` is **exactly** `0x01 · pubkey[32]` · `0x02 · V(8) · nonce[8]` · `0x0C · commitment[32]` · `0x06 · V(1120·n) · kem` · `0x07 · V(64·n) · leaf` in that order for `n = |vout| > 0` outputs, and exactly the first three fields when `n == 0`; any other tag (padding, `0x04`, `0x0D`), any other count, length or order is refused at connect and at DB add (`shekyl_wire::tx_extra::check_coinbase_extra_shape`). Off the coinbase, `0x02` is refused outright (the nonce exists for template search, which only the coinbase does; FA-10's `enc_label` is the tagging channel). **The whitelist is the consensus rule, so adding a tag to it is a consensus amendment ruled here, not an implementation detail of a producer's PR.** The nonce is fixed at 8 bytes because the 32-bit header nonce exhausts a template at `2^32 / 120 s ≈ 36 MH/s`, each extra byte multiplies that by 256, 8 never binds and matches the pool convention (`reserve_size: 8`), and a fixed width carries no length signal; genesis carries eight zero bytes (it was not nonce-searched). Consequence for CEN-M4: the largest grammar-valid coinbase extra is `19 027` bytes (`|vout| = 16`), below the 24 576 relay cap, so the coinbase extra is bounded by consensus for the first time. **Amended 2026-10-10 (`SO-D12i`):** the third field is the secret draw's commitment, in every coinbase, genesis included, with no height gate; its bytes are not judged, and genesis carries 32 zero bytes ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §16.8).
**9.7 Ct** — `ct_type(1)` then:
- `Null` (coinbase, 1 output): `enc_amounts[1×9] · enc_labels[1×9] · outPk[1×32]`
- `Fcmp` (spend): `V(fee) · referenceBlock[32] · enc_amounts[nout×9] · enc_labels[nout×9] · outPk[nout×32] · PqcAuths · Prunable`

  `enc_amount`/`enc_label` = 8B value + 1B tag (9B); `outPk` = 32B commitment;
  the `enc_label` indistinguishability invariant (§2.3) is binding.
**9.8 PqcAuths** (spend only; count = `nvin`, **no length prefix**; EOF-tolerant on read — the empty/pruned form parses, but a spend then fails verify, §13) — per input: `auth_version(1) · scheme_id(1) · flags(u16 LE) · V(pk_len)·pk · V(sig_len)·sig`.
**9.9 Prunable** (Fcmp) — `V(nbp=1) · BpPlus · V(curve_trees_tree_depth) · V(proof_len) · fcmp_proof[proof_len] · pseudoOuts[n_spend×32]`. `BpPlus` + `fcmp_proof` interiors frozen by reference (§6 Q6); `proof_len == proof_size(n_spend, tree_depth)` and Bp+ length is exact by `nout` (§10, canonical-form). `n_spend` = the `txin_to_key` subset of vin: a bond_post vin occupies a pqc_auths slot but carries **no** pseudo-out (its cleartext `bond_credit` rides the CT balance — §2.0); for a pure spend `n_spend == nvin`. Coupling pinned both sides 2026-07-05 (§1.1).
**9.10 Input tag `0x02`** — unassigned. An input carrying it does not parse, so its transaction is refused as an unparseable listed transaction (CEN-G2). No input credits a pass: a pass is credited from an admitted bundle (`ARCHIVAL_SERVE_CREDIT_SPEC.md`, CEN-J29–J37).
**9.11 `archival_bond_post` (0x03)** (gate-4 §3.4.1) — `V(pk_len)·hybrid_public_key · p_canonical_id[32] · post_kind(1) · coupled(post_kind) · holdings{ kind(1), [V(shard_count ≤4096)·shard_id(V)… if ShardSetCompact] } · V(bonded_total_atomic) · V(bond_credit) · V(bond_debit)`, where `coupled` is, by kind: **`5` (JoinMarket)** `V(bspk_len)·bond_spend_pk · V(rspk_len)·receipt_sign_pk[1837] · endpoint[32] · exit_outputs[32]`; **`1` (Reinstate) and `2` (Release)** nothing. `post_kind` `0`, `3` (`HoldingsUpdate`) and `4` (`EndpointUpdate`) are not kinds: `shekyl-wire` reads each as an unknown kind (`BondPostKind::Other`), and the bond-post decoder refuses it (`InvalidPostKind`), as every unknown kind is. *(Grammar rewritten 2026-10-12 against both encoders' write order — `shekyl-wire` `BondPost::write` and `shekyl-archival-retention` `ArchivalBondPostVin::write`, held byte-equal by `shekyl-wire/tests/archival_arms_roundtrip.rs`. It had shown one optional `bond_spend_pk`, no endpoint and no receipt key.)* For a JoinMarket `bonded_total == bond_credit == bond_floor` and `bond_debit == 0`; a Release debits the record's whole balance and a Reinstate moves no money (gate-4 §3.5). **`bond_spend_pk`** is the **GF-1 debit authorizer** (gate-6 §9.6, 2026-06-16): on the wire **iff JoinMarket** (`post_kind == 5`) AND — because the vin rides inside the signed `TxPrefix` — bound by the **surface-A `pqc_auths` slot** over the whole-tx payload hash (SA-2b retired the separate on-vin cSHAKE256 sig-preimage; `SIGNATURE_ALIGNMENT.md` §2.2) — keeps `P_pubkey` identity-only so the identity key never authorizes a value-out. Both decoders require `pk_len == bspk_len == 1996` (the canonical single hybrid key) and `rspk_len == 1837`; any other length is refused at the prefix. **`receipt_sign_pk` (2026-10-12, `FN_DSA_HYBRID.md` §8)** is the persona's receipt key, the canonical Ed25519 + FN-DSA-1024 hybrid public key, mandatory on every JoinMarket: it rides the signed prefix, so the identity slot binds it; CEN-J28 requires it to parse as a key; the connect copies it into the bond record. **`exit_outputs` (2026-12-26, [`REGISTERED_EXIT_OUTPUTS.md`](REGISTERED_EXIT_OUTPUTS.md) REO-D1)** is the hash of the two outputs the persona's release will pay, built ahead by the wallet; the connect copies it into the bond record, and CEN-J38 refuses a Release whose outputs do not hash to it. The C++ decoder has no kind `5`. **Auth placement (F5):** the bond_post **vin body carries no signature** — authorization is the **tx-level `pqc_auths` slot aligned with this vin** (§13; gate-4 §3.4.1:278), identity key on a credit, `bond_spend_pk` on a debit. *(Both Rust encoders above are live and carry every field of this grammar.)*

## 10. Resource bounds (frozen limits — reject on exceed)

| Bound | Value | Enforced | Constant |
|---|---|---|---|
| inputs / tx | **8** | blockchain.cpp:3618 | `FCMP_MAX_INPUTS_PER_TX` (config:211) |
| outputs / tx | **16** | BP+ layout (ct_semantics.cpp:211; tx_verification_utils.cpp:213) | `BULLETPROOF_PLUS_MAX_OUTPUTS` (config:241) |
| tx size | **1,000,000** | tx_verification_utils.cpp:63 | `CRYPTONOTE_MAX_TX_SIZE` (config:44) |
| tx_extra | **24,576** | cryptonote_tx_utils.cpp:579 | `MAX_TX_EXTRA_SIZE` (config:254) |
| PQC pubkey blob | **1,996** single / 13,974 multisig-max | cryptonote_basic.h:347 | `PQC_HYBRID_SINGLE_KEY_LEN` / `PQC_MAX_PUBLIC_KEY_BLOB` (config:291) |
| PQC sig blob | **3,385** single / 23,697 multisig-max | cryptonote_basic.h:350 | `PQC_HYBRID_SINGLE_SIG_LEN` / `PQC_MAX_SIGNATURE_BLOB` (config:293) |
| `nbp` / Bp+ len | **`nbp==1`** AND Bp+ byte length **exact by `nout`** | tx_verification_utils.cpp:213 | `is_canonical_bulletproof_plus_layout`; canonical-form corollary |
| `curve_trees_tree_depth` | `0 < depth ≤ chain depth` (dynamic) | blockchain.cpp:3964,4070 | — |
| `fcmp_proof` len | **exact: `proof_len == proof_size(nvin, tree_depth)`** | reject mismatch | `shekyl_fcmp::tree::proof_size` (tree.rs:549; ffi:1225) — both inputs on-wire; canonical-form corollary |

**Block-level bounds** (not just per-tx):

| Bound | Value | Constant |
|---|---|---|
| tx / block | **0x10000000** | `CRYPTONOTE_MAX_TX_PER_BLOCK` (config:45) |
| block weight | median-window limit (long-term window **100,000**; short-term surge factor **S = 2**) | `CRYPTONOTE_LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE` / `block_weight_short_term_surge_factor` (`shekyl_effective_block_weight_median`) |

**Fossil flag (→ economics / block-weight owner, not this doc):**
`CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE` has **V1/V2/V5** variants
(20,000 / 60,000 / 300,000, config:58-60) — Monero-hardfork lineage. A fresh
genesis has **one** reward zone, not three version-gated ones referencing forks
that never happened here; freezing V1/V2/V5 would immortalize Monero fork history
in the block-weight rule. Surfaced in the bounds pass; the arbitration belongs to
the economics doc. **Arbitration landed and SIGNED — this flag is CLOSED
(census C2-R2 Q1, Rick, 2026-09-06):**
[`CONSENSUS_C2_R2_WEIGHT_FEES.md`](../completed/CONSENSUS_C2_R2_WEIGHT_FEES.md) Q1
ratifies 300,000 (the GAP-7 verification-cost condition discharged passing,
measured on the Pi 4 floor) and specifies the V1/V2 variants +
version-gated getter for deletion at the port. One reward zone; the fork
history the flag warned about does not freeze.

Each is a §7 negative-corpus reject case (a 9-input / 17-output tx, or an
over-cap block, must be rejected by both impls).

## 11. Hashing layer (consensus identities)

- **Tx hash** = `keccak256` over concatenated 32-byte words. **One mixer, in Rust**
  (`shekyl-wire` `transaction/txid.rs`, `mix`); the C++ `calculate_transaction_hash`
  serializes, cuts the blob at the offsets its serializer recorded, and calls it
  (`shekyl_txid_from_segments`) — it hashes nothing and measures nothing (`SHT-Q2`,
  [`ARCHIVAL_SHARD_COUNT_CUTOVER.md`](ARCHIVAL_SHARD_COUNT_CUTOVER.md) §F family 1).
  Three arities, by what the body carries:
  - coinbase (`Null`): **3 words** `H(prefix) · H(base) · null_hash`. A coinbase
    carries no archival good, so no length;
  - FCMP++ with no `pqc_auths` component:
    **4 words** `H(prefix) · H(base) · H(prunable) · L`;
  - FCMP++ spend: **5 words** `H(prefix) · H(base) · H(pqc_auths) · H(prunable) · L`,
    used iff the first input exists and is not `gen` and `pqc_auths` is non-empty.

  `H(prefix)` = hash of the version varint and the prefix fields; `H(base)` = hash
  of the ct type byte through the committed base; `H(prunable)` = hash of the
  prunable region (`null_hash` when a body in hand does not hold it). That digest
  also travels alone — the `txs_prunable_hash` row, and `prunable_hash` beside a
  pruned body — and has one definition, `shekyl-wire` `prunable_hash_of`, which
  the C++ daemon reaches over `shekyl_tx_prunable_hash`.
  **`L` is the transaction's archival length** — the bytes of the tx-level
  `pqc_auths` segment as the body carries it (no count prefix) plus the bytes of
  the prunable region — as a `u64`, little-endian in the low 8 bytes of the word,
  the other 24 zero. It is the operand the shard partition is cut by
  ([`ARCHIVAL_SHARD_T_DERIVATION.md`](../completed/ARCHIVAL_SHARD_T_DERIVATION.md) §8.6): bound
  here, it cannot be reported differently for a transaction that keeps its id. It
  is **not** on the wire and **not** signed — it is measured from the body, or
  supplied beside a pruned one and checked by this recomputation. The three
  arities differ in word count, so no body of one arity shares a preimage with a
  body of another. *Vocabulary:* "3-part" and "4-part", used across the code and
  the design docs, count the **component digests** — 4-part ⇔ the body carries the
  `pqc_auths` component — not the preimage's words; `L` is the word after them.
  ⚠️ The `H(pqc_auths)` preimage is **count-prefixed**: `V(N) · auth₀ · … ·
  auth_{N-1}` — **unlike** the tx *body*, where the count is implicit (`vin.size()`,
  no prefix). The mixer prepends `V(N)` for the hash component only; `L` counts the
  body's bytes, without it.
- **Pruning stable (pruned == full).** The pruned form is the skeleton (`SB-Q2`),
  and it supplies what it no longer holds: `prunable_hash`, `H(pqc_auths)` when
  the prefix carries one, and `L` — from the store's `txs_prunable_hash` /
  `txs_pqc_auth_hash` / `txs_archival_len` rows, or from the daemon RPC reply's
  `prunable_hash` / `pqc_auth_hash` / `archival_len`
  (`Transaction::hash_with_supplied_components`, reached through `SkeletonTx::bind`).
  Every supplied value is an operand of the id it is checked against, so a wrong
  one yields another id, not another transaction under the same id. C++ has no
  pruned txid function: a pruned body has no length there to measure.
- **Block hash** = `cn_fast_hash( V(len) · hashing_blob )`, where
  `hashing_blob = BlockHeader · tx_tree_hash · V(tx_count+1)`. The `V(len)` prefix
  comes from `get_object_hash` serializing the blob as a string
  (format_utils.h:178-183, .cpp:1303-1323). **The PoW hash uses `hashing_blob`
  WITHOUT the `V(len)` prefix** — the two preimages differ.
- **tx_tree_hash** = Merkle tree-hash over `[ miner_tx_hash, tx_hashes… ]`
  (format_utils.cpp:1449-1472).
- The block-202612 hash special-case is Monero chain history — a dead pre-genesis
  branch; **shed** ([`60-no-monero-legacy`]); the vendored Rust `block.rs` carries
  it and the clean crate must drop it.
- **PoW = preimage + seed; the seed is RandomX v2's, not stock.** The above pins
  the PoW *preimage*; PoW determinism also requires the **seed/epoch** — which
  block's hash seeds the cache, the epoch length, the lag (a verifier on the wrong
  seed diverges). The genesis PoW is **Shekyl's own RandomX v2 fork**
  (`external/randomx-v2` + `rust/shekyl-pow-randomx`; in-tree, intentionally
  uncompiled, lands at the Stage-3 RPC cutover), so the seed/epoch is a
  **Shekyl-owned genesis value, deliberate by construction** — not stock to ratify.
  The freeze anchors on **`shekyl-pow-randomx`** (`Seedhash` + cache derivation,
  per `RANDOMX_V2_PHASE2F_PLAN.md`) plus the daemon's epoch-from-height
  (`seedhash.rs:90`) — **not** the stock C++ `rx-slow-hash.c` (`2048`/`64`,
  rx-slow-hash.c:137-188), which is only the v1 lineage. Pin v2's epoch/lag from
  that owner when v2 lands.

## 12. Canonical-form / reject rules (must-reject enumeration)

**The canonical-encoding invariant (the unifier).** A valid blob is **exactly the
bytes that re-serialize to themselves** — `write(read(b)) == b` — enforced
**recursively at every nesting boundary**: the tx within the block, and every
length-prefixed sub-region (a `vec` whose declared length leaves slack, a
`V(extra_len)` that under-reads). Trailing bytes, non-canonical varints (Q10), and
the exact proof/Bp+ length (§10) are all **corollaries** of this one rule, not a
scattered list. The §7 round-trip gate (`write(read(b)) == b`) *is* this invariant;
state it once, the rest follow. Instances:

- **Inputs strictly descending by key image** — `memcmp(ki, last) >= 0 → reject`
  (blockchain.cpp:3642-3663): each key image must be `< ` the previous, so the
  key-image sequence is strictly **decreasing** in `memcmp`/byte order. One rule, two
  guarantees: rejects **unsorted** AND **in-tx duplicate** key images. (Earlier drafts
  of this line said "ascending" — a prose error; the cited `memcmp >= 0 → reject` rule
  is and always was descending.) **Scoped to key-image-bearing inputs** (`fcmp`
  spends). The **no-key-image arms** (`gen`, `bond_post`, and the
  deferred `reward_emission` / membership-only backing) carry no key image and are
  **exempt** from this ordering; their anti-replay is **arm-specific** — coinbase by
  height; bond_post by the consensus bond record; **emission + membership-only by
  per-epoch dedup on the bond record (`claimed_settlement_epochs`), NOT a key
  image** (`FCMP_MEMBERSHIP_ONLY.md:28,397` — the SAL proof does **not** reject
  duplicate tuples; with no key image, in-tx replay protection is the emission
  dedup). **Deferred (F1/F3):** how a no-ki input orders *relative to* ki-bearing
  inputs in a mixed tx, and membership-only's exact in-tx dedup, are owned by the
  emission/membership-only PRs and will refine this rule.
- **Non-canonical varints rejected** (Q10).
- **unlock_time timestamp form rejected** — `unlock_time >=
  CRYPTONOTE_MAX_BLOCK_HEIGHT_SENTINEL (500,000,000) → reject` (blockchain.cpp:3473).
  unlock_time is a **block height only** — a creation cut (Monero allowed the
  timestamp form); otherwise unconstrained for non-coinbase.
- **Trailing bytes — GAP at the oracle; CLOSE at genesis.** `parse_and_validate_tx_from_blob`
  (format_utils.cpp:183) does **not** check exact consumption (no remaining-bytes
  check, no re-serialize compare), so appended garbage yields a different blob for
  the same tx (malleability). **The genesis Rust serializer MUST enforce exact
  consumption** (reject trailing bytes on tx + block parse) — a deliberate creation
  cut; the matching C++ fix is a gate-(c) change.
- Cross-tx/chain double-spend (key image already spent) — blockchain.cpp:3521
  (chain-state, not a parse rule).

Gate = **identical accept/reject** (§7), not round-trip.

## 13. Domain constraints (validator-enforced consensus rules)

- **Coinbase:** `vin.size()==1` (blockchain.cpp:1524); `vin[0]==gen` (1525);
  `gen.height==block height` (1529); `ct type==Null` (1527); single output
  (`max_outs=1`, 1900); `unlock_time == height + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW`
  (`=60`, 1535); outputs sum == block reward (`validate_miner_transaction`).
- **pqc_auths binding (per-arm — F1/F5).** `pqc_auths` is **tx-level**, aligned
  with `vin[]`; per-slot content and the count rule depend on the input arm:
  - **fcmp spend** — one slot per input (the spend auth); `auth_version==1`
    (tx_pqc_verify.cpp:169), `scheme_id ∈ {1 single, 2 multisig}` (:181),
    **`flags==0`** — unknown bits rejected, not ignored (:175).
  - **bond_post** — occupies a **tx-level `pqc_auths` slot aligned with its vin
    index** (gate-4 §3.4.1:278), **not** a sig on the vin body: identity key
    authorizes credit, `bond_spend_pk` authorizes debit (gate-6 §9.6).
  - **coinbase (`gen`)** — **no** `pqc_auths`.
  - **reward_emission** (deferred) — **ML-DSA-65** over a domain-separated vin
    context (single-vs-dual open, `REWARD_EMISSION_VIN_PLAN.md §2:231`).
  - **membership-only** (deferred) — authority is the `R_O` Schnorr leg **inside
    the SAL proof** (`FCMP_MEMBERSHIP_ONLY.md §4`); no `pqc_auths` slot, no ki.

  So the rule is **per-arm**, not a flat `count == vin.size()`. For the common
  all-`fcmp` spend, `count == vin.size()` holds (blockchain.cpp:3752); a bond-post
  tx's count includes its bond_post slot; the coinbase is the none
  exception. **Parse vs verify (precise):** the EOF-tolerant parse (§9.8) *accepts*
  the empty (pruned) form, but a spend with empty or partial `pqc_auths` **fails
  verification** (`tx_pqc_verify.cpp:159`: `size != vin.size() || empty → reject`) —
  *pruned form parses, full form required to verify*, not "empty invalid
  everywhere." **Deferred (F3):** the emission auth count (single/dual ML-DSA) and
  membership-only placement are owned by their PRs and will refine this rule.
- **referenceBlock (wire = 32 B block hash):** validity window `tip −
  FCMP_REFERENCE_BLOCK_MAX_AGE(100) ≤ ref_height ≤ tip − FCMP_REFERENCE_BLOCK_MIN_AGE(5)`
  (blockchain.cpp:3946-3954). **Canonical selection (CURVE_TREE_CLIENT §5):**
  `reference_height = tip − 6` (REF_ANCHOR_AGE; wallet-uniform to prevent
  fingerprinting — distinct from `SPENDABLE_AGE=10`), with proactive re-anchor at
  `+50` (REBUILD_AT) before the MAX_AGE cutoff.
- **CT balance:** `Σ pseudoOuts == Σ outPk + fee` (+ `bond_credit` for bond-post) —
  `verCtSemanticsSimple` / `shekyl_fcmp_verify` (tx_verification_utils.cpp:234;
  blockchain.cpp:4125). The general spend rule (the bond floor §2.0 is the
  bond-post case of this).
- **Archival arms (single-wave, spec-grounded):** `bond_post` is **JoinMarket-only
  at genesis** (`post_kind==JoinMarket`, else reject — `bond_post.rs:44`); for
  JoinMarket `bonded_total == bond_credit == bond_floor(holdings)` and
  `bond_debit==0` (`bond_post.rs`); its **identity signature rides a tx-level
  `pqc_auths` slot aligned with the vin** (gate-4 §3.4.1:278; F5), not the vin body.
  **Reopen (rule-21):** testnet may force a wire
  change pre-genesis (free).
- **Versions:** block `major=1, minor=0`; tx `version=3` (Q12). The format is
  version-frozen — a later format is a hard fork (V4 = lattice-only).

## 14. Round-1 adopted refinements (2026-06-20)

Both §14 cuts **adopted**, each stronger than first proposed; §10/§11 completed:

1. **Canonical-encoding invariant (adopted, generalized).** The trailing-byte cut
   becomes the recursive canonical-form rule (§12): `write(read(b)) == b` at every
   nesting boundary. Trailing bytes, non-canonical varints (Q10), and exact
   proof/Bp+ length are all corollaries of this one rule.
2. **Exact determined lengths (adopted, tighter than a cap).** `fcmp_proof` is
   `proof_len == proof_size(nvin, tree_depth)` **exactly** (§10) — no cap value, no
   magic constant; Bp+ byte length is exact by `nout`. Canonical-form corollaries.
3. **§10 completed** with block-level bounds (`CRYPTONOTE_MAX_TX_PER_BLOCK`,
   block-weight machinery). **Reward-zone (resolved):** shed the V1/V2/V5 fork-era
   gating (fossil — the live code already uses only `_V5`) → **one** genesis
   penalty-free zone, **sized for Shekyl tx weight, not transcribed 300 K**. Math:
   a 1-in/2-out Shekyl transfer ≈ **~9 KB** (PQC pk 1,996 + sig 3,385 + FCMP++
   ~2.5 K + Bp+ ~0.7 K + outputs/base ~0.5 K) ≈ ~5–6× a Monero tx; to hold a
   comparable ~175–225 tx/block at the floor → **≈ 2,000,000 B (2 MB)**. It is a
   **soft floor** (penalty above; median grows; ≥ 2× `MAX_TX_SIZE`), so economics
   owns the final number — this is the sized starting value, not freeze-critical,
   and lives in `config`/block-weight, **not** this wire-format doc.
4. **§11 completed**: PoW = preimage + seed; the seed is **RandomX v2's** (Shekyl's
   fork — `external/randomx-v2` + `shekyl-pow-randomx`, genesis PoW landing at the
   Stage-3 RPC cutover), owned by `shekyl-pow-randomx` per `RANDOMX_V2_PHASE2F_PLAN`
   — a deliberate Shekyl genesis value by construction, **not** stock `rx-slow-hash.c`.

All free pre-genesis (hard forks later).

## 15. Design-doc + structural review (2026-06-20) — changelog (applied above)

This section is a **changelog, not a pending plan**: every correction below is
already reflected in the body (§2–§14). It records *why* the earlier code-derived
draft was wrong so the reasoning isn't lost.

**Method correction (the root cause).** The genesis format has two layers, and
they have different authorities:
- **Inherited Monero-lineage** (block, header, tx-prefix framing, varint,
  hashing, coinbase shape, ct base/prunable framing, bounds): the C++ daemon is a
  *complete* oracle (validated against a live blob). §9–§14 hold for these.
- **Shekyl-native** (archival arms, the per-output PQC scan fields, the
  reward-emission economy, the membership-only spend): the **design docs +
  Rust impl are the authority**; the **C++ is incomplete** (e.g. it omits
  `bond_spend_pk`). Differential-testing these against C++ is invalid. §2/§9 were
  built code-first and are wrong/incomplete here.

**Gaps found (spec-grounded, cited):**

1. **`bond_post` omits `bond_spend_pk`** — gate-4 §3.4.1 puts it on the wire
   (JoinMarket-conditional, `varint len + canonical bytes`); it rides inside the
   signed `TxPrefix`, so the surface-A `pqc_auths` slot binds it (SA-2b retired
   the separate on-vin sig-preimage, `SIGNATURE_ALIGNMENT.md` §2.2). It is the
   GF-1 debit-authorizer (gate-6 §9.6, 2026-06-16) that keeps `P_pubkey`
   identity-only.
   The **key derivation already exists** (`archival_p.rs:120-123`, KAT'd); only the
   **wire/record surfacing** is open and lands in the clean crate (§4),
   **not** by patching the to-be-retired `bond_wire.rs`. **Security-critical.**
2. **`tx_extra` 0x06 (PQC KEM ct) is not opaque** — ~~per output~~ **one field
   per tx** (refuted 2026-09-05, §9.6a):
   `varint(len) · (x25519_eph[32] · ML-KEM-768 ct[1088]) × n_outputs`, consensus
   requires `len == 1120·n_outputs` (CEN-I19)
   (FA-6 / POST_QUANTUM_CRYPTOGRAPHY §Phase 2; `extra.rs` `PqcKemCiphertext`).
3. **`tx_extra` 0x07 (PQC leaf entries)** = per-tx `(CM[32] ‖ record[32]) × n_outputs`
   concatenated (vout order), ~~**not self-describing** — parsed by output count~~
   **length-prefixed** (refuted 2026-09-05, §9.6a); consensus requires
   `len == 64·n_outputs` and every `CM` a canonical prime-order non-identity
   point (CEN-I19 shape + `PL-D3` content rule)
   (FA-6 §3.1; CT2_DRAIN_ORDER §3.1; `FCMP_SPEND_LINKABILITY.md` §6.2).
4. **`view_tag` derivation is wrong in §2.2** — it is `HKDF-SHA512(ml_kem_ss,
   salt=shekyl-view-tag-prefilter-v1, label‖output_index_le64)[0]`, off the
   **ML-KEM** shared secret (FA-6 §4.2; `derivation.rs:263`), *not* keccak off the
   X25519 ECDH. Correct the §2.2 rationale.
5. **Two genesis input arms are absent** — `txin_archival_reward_emission` (loud
   reward; `reward_P(E)=floor(budget·credited_P/Σwork)`, u128-numerator;
   per-epoch dedup on the bond record; **ML-DSA-65 auth** (single-vs-dual open,
   plan §2:231; a hard merge blocker)) and the **membership-only spend** (no
   key_image; `R_O`/`s_α`/`s_y`
   Schnorr; backs emission). Owned by `REWARD_EMISSION_LEG.md` /
   `REWARD_EMISSION_VIN_PLAN.md` / `FCMP_MEMBERSHIP_ONLY.md`; **not in code yet**
   (deferred to the emission-vin PR). The genesis format includes them.
6. **CT rename is Phase-5** (wallet2 retirement), **not** a genesis gate-(c)
   change (`CT_SURFACE_NAMING_PIN.md`); wire tags + type values are already
   genesis-locked. Fix the §2.3/§5 framing.
7. **`referenceBlock`** wire is 32 B (correct), but the canonical *selection* is
   `reference_height = tip − 6` with proactive rebuild at `+50`
   (`CURVE_TREE_CLIENT.md §5`); §13 had only the 5–100 validity window.

**Confirmed correct** (no change): block-hash `varint(len)` prepend; PoW
preimage; coinbase `+60` maturity; `ct` Null/Fcmp values; `enc_amount`/`enc_label`
9 B; `serve_credit` sig-preimage (le64/le32 fixed-width); `nbp==1`; the §10 bounds.
(Several agent-flagged "divergences" — reward-hidden, dedup-nullifier, coinbase
`+10` — were against an *assumed* freeze, not this one, and do not apply.)

**Applied (changelog — reflected in the body above, not pending).**

*Pass 1 (gaps 1–7, spec-grounding):* `bond_spend_pk` + preimage → §2.1/§9.11;
`tx_extra` 0x06/0x07 → §9.6a; `view_tag` derivation → §2.2; reward-emission +
membership-only → §2.1; CT rename → Phase-5 (§2.3/§5); `referenceBlock` selection →
§13.

*Pass 2 (structural review F1–F6, 2026-06-20):*
- **F4** — status scrubbed to one (spec-grounded, **not** ratified): header, §8,
  §9, §14.
- **F2** — FA-6 ML-KEM `view_tag` named a pre-genesis impl blocker + a **scan-time
  KAT** added (because the wire byte-corpus can't catch a derivation mismatch):
  header, §6 Q13, §8.
- **F1** — genesis tx-shape + **arm-mixing taxonomy** (§2.5); §12 (ki ordering/dedup
  scoped to ki-bearing inputs) and §13 (`pqc_auths` per-arm) generalized across the
  full arm set.
- **F5** — `bond_post` identity sig placed in a **tx-level `pqc_auths` slot aligned
  with the vin** (§9.11/§13).
- **F3** — reward-emission + membership-only relabeled **deferred sub-freeze** (not
  "frozen by reference"); emission genesis tag pinned (`0x04` dense / `0x06` C++):
  §2.1, header.
- **F6** — this section reframed as a changelog.

The inherited surface (§9.1–9.9 framing, §10–§12) carries over unchanged.

**Still open before ratification:** the `bond_spend_pk` wire surfacing, and the
emission / membership-only **deferred sub-freezes** (which may refine §2.5/§12/§13
when their PRs land). *(The FA-6 `view_tag` scanner/builder switch + scan-time KAT are
**resolved** — §6 Q13.)*
