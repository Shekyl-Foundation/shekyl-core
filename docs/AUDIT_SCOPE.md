# FCMP++ 4-Scalar Leaf Circuit Audit Scope

> **Last updated:** 2026-12-30
>
> **4-scalar leaf circuit audit HELD** until the launch proof is chosen (CMV-Q4, 2026-12-30). The separate Unclamped Montgomery DH Composition review goes ahead. See the [curve margin round](design/CURVE_MARGIN_ROUND.md).
>
> **Phase:** 9 — Security Audit Preparation
>
> **The code under review is first-party.** The FCMP++ crates came from
> monero-oxide through Shekyl's fork and have been Shekyl's own since
> 2026-12-04: `shekyl-fcmp-proofs`, `shekyl-fcmp-membership`, `shekyl-gbp`,
> `shekyl-gbp-circuit`, `shekyl-ec-gadgets`, `shekyl-ec-divisors`,
> `shekyl-helioselene`, `shekyl-bulletproofs` and `shekyl-curve-generators`
> (`rust/`). The fork is no longer a source. Each crate's README records where
> it came from and every upstream change read since (Materials, below).
>
> **Pointer (2026-08-26):** spend-path hybrid remains Ed25519 + ML-DSA-65 (this
> doc). Address v2 adds a 48-byte SLH-DSA-192s field for message signing —
> [`design/WALLET_MESSAGE_SIGNING.md`](design/WALLET_MESSAGE_SIGNING.md) SM-R-8.
> Lock-tier confidential *claim* verification is **out of scope** (retired;
> see the replacement section below).

## Summary

Commission a scoped third-party security review of Shekyl's modification to
the FCMP++ curve tree leaf format, extending from 3 scalars (upstream Monero)
to 4 scalars (Shekyl, with PQC binding).

The 4th scalar (`CM.x`, the x-coordinate of a Pedersen commitment to the
hash of the per-output hybrid PQC public key, opened in-circuit — `PL-D3`)
cryptographically binds a post-quantum public key (ML-DSA-65) to each curve
tree leaf. This is the core modification that
enables Shekyl's dual-layer security model: classical FCMP++ membership proof
+ quantum-resistant spend authorization. The audit must verify that this
extension preserves the zero-knowledge proof system's security properties.

---

## Scope

### In-Scope

1. **4-scalar leaf circuit modification**
   - Verify adding `CM.x` as 4th Pedersen commitment term, and the in-circuit
     opening leg `K + r·J = CM` (`first_layer`), preserves:
     - **Soundness** — cannot prove membership for non-existent leaves
     - **Zero-knowledge** — proof does not leak which leaf was used
     - **Completeness** — honest prover can always produce a valid proof
   - Review chunk size and branching factor impact (Selene: 38, Helios: 18)
     with 4-scalar leaves vs. upstream 3-scalar leaves

2. **Shekyl's modifications in the first-party FCMP++ crates**
   (`shekyl-fcmp-membership`, `shekyl-fcmp-proofs` and the crates they build on)
   - The leaf, `ShekylLeaf` (`rust/shekyl-fcmp/src/leaf.rs`): 3→4 scalars,
     96→128 bytes per leaf
   - Circuit constraint additions for the 4th scalar
   - Generalized Schnorr Protocol (GSP) transcript changes
   - Key image and pseudo-output public input handling unchanged (verify)

3. **PQC commitment binding**
   - Circuit correctly constrains 4th leaf scalar = `CM.x` where the claimed
     `CM` satisfies `K + r·J = CM` for the public `K` and a witness `r`
     (`circuit.rs` `first_layer`; incomplete addition's exclusions are matched
     by the derivation-side exceptional-value guard)
   - `k = H_ℓ(pqc_pk)`: cSHAKE256 under `shekyl/pqc-leaf-key-v1`, 64-byte read
     reduced mod ℓ, implemented once in
     `rust/shekyl-crypto-pq/src/leaf_commitment.rs:126` (`pqc_key_scalar` — the
     single source)
   - The consensus entry: `shekyl_fcmp::leaf::PqcKeyScalar::from_pqc_auth` →
     `shekyl_crypto_pq::signature::pqc_leaf_key_bytes` (the whole key for a
     solo slot; the committed form `0x02 ‖ n ‖ m ‖ h_1 ‖ … ‖ h_n` for a
     multisig one, never the revealed signer keys) →
     `PqcKeyScalar::from_pqc_public_key`, which forwards to `pqc_key_scalar`.
     The choice of bytes is in scope: the bytes a spend's slot hashes must be
     the bytes the spent output's leaf committed to
   - Blind derivation `r` (HKDF, `shekyl-pqc-leaf-blind ‖ idx ‖ ctr`) and the
     NUMS generators `PQC_LEAF_COMMITMENT_G_K` / `_J`
   - Public input handling: the verifier derives `K = k·G_k` from each
     revealed key (`shekyl_fcmp::proof::verify` takes the scalars)
   - Hiding: no published per-output value (`CM`, the record, the leaf) is a
     function of `pqc_pk` alone (`FCMP_SPEND_LINKABILITY.md` §6.2, the
     fix-falsifier `pl_d1_fix_falsifier.rs`)

4. **Cross-check: the consensus caller of proof verification**
   - `I15::verify` (`rust/shekyl-chain-rules/src/rules/tx_against.rs`)
     proves a set of spends, named by input slot: it assembles the inputs of
     `shekyl_fcmp::proof::verify` (key images, pseudo-outs, PQC key scalars,
     tree root, depth and the transaction's network-bound signable hash)
   - Three rows call it, each with its own set: every input of a spend
     (CEN-I15), an emission's `ToKey` fee inputs (CEN-J26) and a bond post's
     funding spends (CEN-J27). Daemon-rpc's K12, the pool's door, reaches the
     same body (`shekyl_mempool::stateless` → `judge_lone_stateless` →
     `judge_proofs`)
   - The pseudo-outs are indexed by spend ordinal; the auths, and the key
     images and key scalars taken from them, by input slot. Verify that
     alignment for each caller's set: the `n`-th named slot's key image and
     key scalar meet the `n`-th pseudo-out, with no truncation or shift

### Out-of-Scope

- Full FCMP++ proof system re-audit (covered by Veridise audit of upstream)
- KEM implementation (standard FIPS 203 ML-KEM-768)
- ML-DSA signing (standard FIPS 204 ML-DSA-65)
- Classical cryptography (Ed25519, Bulletproofs+)
- Networking, consensus, database, or RPC code
- Economic model (staking, fee burn, emission)

---

## Targeted Review: Unclamped Montgomery DH Composition

> **Scope:** Separate from the 4-scalar leaf audit above. Can be
> commissioned as a smaller targeted review or folded into a broader
> wallet-crypto audit. Must be completed before mainnet.

### Summary

Shekyl's hybrid KEM classical component performs unclamped Montgomery DH
over Curve25519 rather than RFC 7748 X25519. The protocol binds the X25519
public key to the Ed25519 view key via the standard Edwards→Montgomery
birational map and uses the view secret key directly as the unclamped
Montgomery scalar. Low-order Montgomery point rejection replaces X25519's
scalar clamping as the cofactor-safety mechanism.

This is a novel cryptographic composition with four properties that require
independent verification:

1. **Edwards→Montgomery correctness and edge cases**
2. **Unclamped DH safety** (scalar not clamped; cofactor safety via
   point rejection)
3. **Low-order point rejection** (completeness of the check)
4. **Identity composition** (view-scanning identity collapsed with
   encap identity: KCI implications, forward-secrecy properties)

For the protocol specification of these properties, see
`POST_QUANTUM_CRYPTOGRAPHY.md` §X25519 Binding to View Key and
§DH Semantics.

### In-Scope

1. **Edwards→Montgomery conversion correctness**
   - `ed25519_pk_to_x25519_pk`: birational map with non-canonical y
     rejection, identity rejection, and zero-u rejection
   - `ed25519_sk_as_montgomery_scalar`: unclamped scalar interpretation
   - `is_low_order_montgomery`: cofactor-8 low-order point detection
   - Verify: is the set of rejected inputs exactly the set of inputs
     that would produce exploitable DH outputs?
   - Verify: does sign-bit ambiguity (two Edwards points per Montgomery
     u-coordinate) cause any interoperability or security issue?
   - File: `rust/shekyl-crypto-pq/src/montgomery.rs`

2. **Unclamped DH safety analysis**
   - The production path is in `output.rs`. Sender: `construct_output`,
     whose ephemeral DH runs in `encapsulate_from` (shared with
     `rederive_combined_ss`). Recipient: `x25519_shared_secret`, which
     `scan_output` and `scan_output_recover` run
   - `kem.rs`'s `HybridX25519MlKem` (`encapsulate` / `decapsulate`) is a
     test fixture: no production path calls it, and it is not the path
     under review
   - Verify: with the view secret interpreted as `Scalar::from_bytes_mod_order`
     (already reduced mod ℓ), does the absence of clamping introduce any
     information leakage or DH-output bias beyond what low-order rejection
     addresses?
   - Verify: is there a timing or side-channel distinction between clamped
     and unclamped scalar multiplication in `curve25519-dalek`?
   - File: `rust/shekyl-crypto-pq/src/output.rs`

3. **Low-order point rejection completeness**
   - The check is `(Scalar::from(8) * point).is_identity()`
   - Verify: does this correctly identify all 12 low-order points on
     Curve25519's Montgomery form (orders 1, 2, 4, 8)?
   - Verify: no valid transaction ephemeral key can be falsely rejected
   - Verify: constant-time behavior of the rejection check
   - Test vectors: `docs/test_vectors/PQC_TEST_VECTOR_005_X25519_DERIVATION.json`

4. **KCI and forward-secrecy composition**
   - The view-scanning identity and KEM-encap identity are now the same key
     (view key in Edwards form = DH key in Montgomery form)
   - Verify: does this collapse introduce a key-compromise impersonation
     (KCI) path that did not exist when the keys were independent?
   - Verify: forward secrecy against a quantum adversary still depends only
     on the ML-KEM component, not on the classical DH
   - Verify: the composition `HKDF(unclamped_dh_ss || ml_kem_ss)` remains
     a secure combiner when the DH scalar is a mod-ℓ-reduced Ed25519 scalar

5. **The X25519 derivation's call sites, public and secret**
   - Public: `ed25519_pk_to_x25519_pk` (`rust/shekyl-crypto-pq/src/montgomery.rs`)
     is the one derivation of a recipient's X25519 key from its view key.
     Every production caller:
     - `rust/shekyl-tx-builder/src/outputs.rs:118`
     - `rust/shekyl-crypto-pq/src/coinbase.rs:49`
     - `rust/shekyl-crypto-pq/src/archival_p.rs:439`
     - `rust/shekyl-crypto-pq/src/account.rs:502` (`rederive_account`, the
       account's KEM keys from the seed) and `:588`
       (`check_pqc_public_key_matches_view`, which the address-derivation
       vectors call)
     - `rust/shekyl-engine-core/src/engine/drain_dispatch.rs:318`
     - `rust/shekyl-engine-core/src/engine/proofs.rs:367`
     - `rust/shekyl-genesis-tool/src/builder.rs:88`
   - Secret: the view secret is the X25519 secret.
     `rust/shekyl-engine-core/src/engine/local_keys.rs:186` takes it from
     the account's keys (a persona's,
     `rust/shekyl-engine-core/src/engine/pscan/persona_scanner.rs:116`).
     `x25519_shared_secret` (`rust/shekyl-crypto-pq/src/output.rs`) forms the
     view secret's DH scalar through `ed25519_sk_as_montgomery_scalar`, the
     one place that scalar is formed
   - The sender's ephemeral scalar is a different scalar: `construct_output`
     forms it from the per-output seed, in `encapsulate_from`
     (`rust/shekyl-crypto-pq/src/output.rs:395`)
   - Verify both sides: no call site clamps, or derives an X25519 key or
     scalar other than through these

### Key Questions for the Reviewer

1. Does unclamped Montgomery DH with explicit low-order point rejection
   provide security equivalent to RFC 7748 X25519 for this use case
   (DH secret is an Ed25519 scalar, already reduced mod ℓ)?

2. Is `(Scalar::from(8) * point).is_identity()` the complete and correct
   low-order check for Curve25519's Montgomery form, covering all 12
   points of order dividing the cofactor?

3. Does the Edwards→Montgomery conversion produce correct results for
   all valid Ed25519 public keys, including points near the identity and
   points with non-zero torsion component?

4. Is the HKDF combiner `HKDF(unclamped_dh_ss || ml_kem_ss)` a sound
   KEM combiner when the DH input scalar is not independently random but
   is deterministically derived from the Ed25519 view key?

5. Does collapsing the scanning identity and the DH-encap identity into
   a single key introduce a KCI path, or is this equivalent to the
   existing Monero stealth-address model where the view key was already
   the ECDH identity?

---

## Materials to Provide

| Material | Location | Description |
|----------|----------|-------------|
| The first-party FCMP++ crates | `rust/shekyl-fcmp-proofs`, `rust/shekyl-fcmp-membership`, `rust/shekyl-gbp`, `rust/shekyl-gbp-circuit`, `rust/shekyl-ec-gadgets`, `rust/shekyl-ec-divisors`, `rust/shekyl-helioselene`, `rust/shekyl-bulletproofs`, `rust/shekyl-curve-generators` | The proof system with the 4-scalar modifications; Shekyl's own code since 2026-12-04 |
| Their provenance | Each crate's `README.md`, "Provenance" | `shekyl-fcmp-proofs`, `shekyl-bulletproofs` and `shekyl-curve-generators` came from Shekyl's fork at `2753111c50`, on upstream `066229801a`; the other six from the fork at `100473a166` |
| Upstream changes read since | Each README's "Upstream commits read" (the three above) or "Every change since the audited commit" ("since it was vendored" for `shekyl-ec-divisors`) | Every upstream change ported or rejected, with the reason |
| The upstream watch | `rust/UPSTREAM_WATCH.toml` | monero-oxide's `fcmp++` branch, reviewed through `676a83a` (2026-12-03); a later commit on a mapped path fails the weekly run |
| `shekyl-fcmp` crate | `rust/shekyl-fcmp/` | Rust FCMP++ integration: leaf hashing, proof calls |
| `shekyl-crypto-pq` crate | `rust/shekyl-crypto-pq/` | PQC crypto: KEM, output construction/scanning, Montgomery conversion |
| FCMP++ specification | `docs/FCMP_PLUS_PLUS.md` | Full technical reference |
| PQC specification | `docs/POST_QUANTUM_CRYPTOGRAPHY.md` | PQC key derivation, DH semantics, X25519 binding |
| X25519 derivation test vectors | `docs/test_vectors/PQC_TEST_VECTOR_005_X25519_DERIVATION.json` | Pinned Ed25519→X25519 derivation, unclamped DH, combined_ss |
| 4-scalar leaf vectors | `docs/test_vectors/PQC_LEAF_COMMITMENT_KAT.json`; `a_seeded_proof_is_pinned_byte_for_byte` (`rust/shekyl-fcmp/src/proof.rs`) | The leaf commitment's pinned vectors; a seeded proof pinned byte for byte |
| Stressnet results | `stressnet_reports/`, written by `tests/stressnet/monitor.py` | 4-week sustained-load test data |

---

## Auditor Guidance

### Key questions for the auditor

1. Does adding a 4th Pedersen generator to the leaf commitment introduce any
   algebraic relationship that could be exploited to break soundness?

2. Does the 4th scalar's derivation (`CM = H_ℓ(pqc_pk)·G_k + r·J`) satisfy
   the binding and hiding requirements for the Pedersen commitment scheme,
   and does the in-circuit opening compose soundly with the leaf commitment?

3. Are the chunk widths (38/18) still optimal or safe with 128-byte leaves
   instead of 96-byte leaves? Are there performance or security edge cases
   at tree depth boundaries?

4. Does the GSP transcript correctly commit to all 4 leaf scalars, preventing
   selective disclosure or substitution of the PQC binding?

5. Is there any information leakage about the leaf index through the 4th
   scalar (e.g., timing, algebraic distinguishability)?

### Reference material

- Veridise FCMP++ audit report (upstream Monero, 3-scalar leaves)
- Generalized Schnorr Protocol construction papers
- Helios/Selene curve cycle specification

---

## Success Criteria

- **No soundness breaks found** — no way to prove membership for fabricated leaves
- **No zero-knowledge property violations** — proof reveals nothing about the spent leaf
- **Completeness preserved** — honest prover with valid leaf always succeeds
- **No binding weaknesses** — 4th scalar cannot be substituted without detection
- **Written report** with severity classifications (Critical / High / Medium / Low / Informational)

---

## Timeline

| Milestone | Target |
|-----------|--------|
| Stressnet gate passes (Phase 7.7) | Prerequisite |
| Audit engagement begins | After stressnet gate |
| Expected audit duration | 2–4 weeks |
| Deliverable | Written security assessment report |
| Finding remediation window | 2 weeks after report delivery |
| Re-audit of fixes (if needed) | 1 week |

---

## V3.1 PQC Multisig — Expanded Audit Surface

> **Added:** 2026-04-13
>
> **Scope:** V3.1 equal-participants PQC multisig protocol
> (PQC_MULTISIG.md). This section extends the audit scope above to cover
> the multisig-specific attack surface introduced in V3.1.

### In-Scope

1. **KDF domain separation** (`shekyl-crypto-pq/src/multisig_output.rs`,
   `derivation.rs`)
   - The member signing seed (`shekyl-v31-hybrid-sign`), the key-hash AEAD key
     (`shekyl-output-multisig-key-hashes`), the key-hash domain
     (`shekyl/multisig-key-hash-v1`) and the transport secret
     (`shekyl/multisig-transport-v1`)
   - No label collision across single-signer and multisig paths
   - Each member's encapsulation randomness is distinct (`derive_kem_seed`
     binds the recipient's keys)

2. **HKDF-derived Ed25519 scalar for FCMP++ prover**
   - `derive_multisig_signing_key` produces a valid Ed25519 scalar
   - Bit-clamping behavior is correct for the FCMP++ circuit
   - No bias in derived scalars

3. **FCMP++ proof binding to Y_prover** — **OUT OF SCOPE (Option-D deleted, MS-5 PR-B):**
   Option E′ has no mandatory prover; `rotating_prover_index`, `group_id`, and the
   `ProverOutput`/equivocation machinery are deleted (`PQC_MULTISIG.md` §11 banner).
   Retained here only so the audit index stays contiguous.
   - ~~`multisig_pqc_leaf_hash` correctly binds the rotating prover's key~~
   - ~~`fcmp_proof_commitment` in `ProverOutput` is collision-resistant~~
   - ~~Equivocation detection via commitment comparison is sound~~

4. **Rotating prover assignment grinding resistance** — **OUT OF SCOPE (deleted, see item 3)**
   - ~~`rotating_prover_index` uses `cn_fast_hash(group_id || tx_secret_key_hash || reference_block_hash || output_index)`~~
   - ~~Cost to grind a favorable assignment exceeds feasibility threshold~~
   - ~~Output-index binding prevents per-output grinding~~

5. **SpendIntent validation pipeline** (13 checks, `PQC_MULTISIG.md` §9.2–§9.6)
   - Structural, temporal, chain-state, and balance validation
   - No bypass via malformed fields or edge-case timing

6. **Honest-signer invariants I1–I7** (`invariants.rs`)
   - All 7 invariants correctly enforced at their specified points
   - Assembly consensus (I6) rejects mixed commitments

7. **Ceremony files** (`shekyl-crypto-pq/src/multisig_blob.rs`, `multisig_envelope.rs`; `shekyl-multisig/src/envelope.rs`)
   - XChaCha20-Poly1305 under one HKDF-SHA-512 key per group, from the group transport secret; only the format version is in the clear (R-10)
   - A random 24-byte nonce per file, so a restored wallet cannot repeat one
   - The sender signature under the member's envelope key (R-6), and the import check order: version and length before any key, then parse, fingerprint, sender index, signature, type
   - The group key, the plaintext working buffer and the signing frame's input zeroize on drop, including a seal the cipher refuses

8. **CounterProof verification** — **OUT OF SCOPE (deleted with the intent's `tx_counter`, ruled 2026-11-13):** replay is the reference block's age, the held nonce bound to one intent hash, and consensus key images; a member commits to at most one live intent per input (`PQC_MULTISIG.md` §9.2)

9. **Griefing defense** (`GriefingTracker`)
   - Per-output cost is bounded
   - Rate limiting prevents resource exhaustion from invalid outputs

### Out-of-Scope

- GUI components (presentation layer, no crypto)
- Moving ceremony files between members (the wallet moves no bytes; the files themselves are item 7)

### Deliverables

This scope overlaps with Phase 5 (adversarial review) and Phase 6
(cryptographer review). Findings from either review are tracked in
`docs/FOLLOWUPS.md` and remediated via targeted branches.

---

## Confidential stake claim verifier — RETIRED

Lock-tier confidential staking (`txin_stake_claim_v2`, 5-scalar staking
subtree, `h_bind`, entitlement remainder) is **deleted**, not deferred.
Do not audit or implement that surface.

Living staking review targets are archival:

- Bond post / join-Market / Release: [`design/ARCHIVAL_BOND_GATE4.md`](design/ARCHIVAL_BOND_GATE4.md)
- Reward emission vin: [`design/REWARD_EMISSION_LEG.md`](design/REWARD_EMISSION_LEG.md), [`design/REWARD_EMISSION_VIN_PLAN.md`](design/REWARD_EMISSION_VIN_PLAN.md)
- Wallet FSM: [`design/PHASE_2B_FSM_RETOOL.md`](design/PHASE_2B_FSM_RETOOL.md), [`design/PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md)
- Mechanism overview: [`V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md)

The former in-scope list (5-scalar `h_bind`, window arithmetic, `ρ` remainder,
ClaimLinkability, `txin_stake_claim_v2` transcript) is historical only. Git
history of this file before 2026-08-26 has the Round-1 pin text.

## Related Documents

- `docs/FCMP_PLUS_PLUS.md` — Full FCMP++ specification
- `docs/POST_QUANTUM_CRYPTOGRAPHY.md` — PQC specification
- `docs/RELEASE_CHECKLIST.md` — Mainnet release gates
- `tests/stressnet/README.md` — Stressnet operational guide
- `shekyl-dev/docs/TESTNET_REHEARSAL_CHECKLIST.md` — Testnet rehearsal runbook
