# Signature Alignment Round (SA)

**Status:** **ROUND CLOSED 2026-08-14** — every PR merged (SA-1..6 +
SA-2b + the SA-3 batch + the bond-watch follow-on), every ruling
ratified (SA-R-1..7), and the conventions tail executed
(`feat/sa-rt-round-close`): the SA-R-7 pattern gate is live
(`shekyl-ffi/tests/ffi_boundary_ratchet.rs`, both-directions pins on raw
`from_raw_parts`/`with_capacity`; second helper clone absorbed), the
house conventions are rules (`40`/`30`/`42` additions + new
[`46-shell-gate-exits`]), and the FOLLOWUPS rewrap landed. Historical
status below kept as written. Previously: ROUND OPEN — rulings SA-R-1…SA-R-6 RATIFIED 2026-08-09; PR-SA-1
(#426), SA-2 (#428), SA-2b (#432), SA-3a (#436), SA-3b (#438), SA-3c (#443),
SA-3d (#446), SA-4 (#450), SA-5 (#458) + the bond-watch follow-on (#463)
MERGED; **PR-SA-6 in flight** (`feat/sa6-cbom-close`: CBOM §1/§2/§4/§6
filed and closed; untrusted-cast census done — one live cap-before-reserve
bug fixed, the FFI crate-root cast-allow narrowed, four ungated crates wired
into the workspace lints — and the §2.3 SA-R-7 ruling RATIFIED 2026-08-14;
`bounded_capacity` now owns the live wire-count reserves; residual = the
source-scan pattern gate + bare-`from_raw_parts` police, filed to the
conventions tail).
**Family:** `SA-*` (registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) at birth, rule 194).
**Trigger:** the message-signing round (SM, [`WALLET_MESSAGE_SIGNING.md`](WALLET_MESSAGE_SIGNING.md))
established the house standard for hybrid signing — nested combiner,
structural domain separation, pinned ctx, hedged nonces — and doing it
correctly made visible that the oldest and most consensus-critical hybrid
scheme in the tree predates every part of that standard.

---

## 1. Grounded inventory (dev `95aa83061`, verified 2026-08-09)

### 1.1 The finding: `HybridEd25519MlDsa` is a parallel combiner

`shekyl-crypto-pq/src/signature.rs:299–302`: Ed25519 and ML-DSA-65 each sign
the same bare `message` independently, ML-DSA with empty ctx. This is the
weakly-separable parallel construction Bindel–Hale (2023/423) warns about and
that SM-R-3 rejected for message signing: either half is a standalone valid
signature over the message; non-separability is provided by the fixed-length
encoder (`CANONICAL_LEN = 3385`, both fields mandatory), not the cryptography;
domain separation is caller-supplied, not structural; the module docstring
states "both signatures must verify," which SM-R-3 established is insufficient
as a security property.

### 1.2 Call-site census — nine production sites, not two

| Site | Op | Signed input | Structural domain? |
|---|---|---|---|
| ~~`shekyl-archival-bond-builder` S1 on-vin sign~~ | — | — | **Deleted in SA-2b** (§2.2): bond vin rides generic surface-A `pqc_auths` (see `stake_engine/bond.rs` bond-slot row). Live census = eight sites below |
| `shekyl-archival-retention/src/attestation_wire.rs` (`verify_pass_countersignature`) | verify | `pass_countersignature_message(header[72], shard_id, delivery_digest)` — decoded `nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32] ‖ shard_id_le[8] ‖ delivery_digest[32]` | **no** — bare transcript; scheme domain `shekyl/archival-attestation-scheme-v3` is supplied to `verify` (row E of §5) |
| `shekyl-crypto-pq/src/output.rs:991` | sign | caller's `message` (`sign_pqc_auth_for_output`) | **no** — bare |
| `shekyl-engine-core/…/stake_engine/bond.rs:313` | sign | `bond_payload_hash` | **no** — bare hash |
| `shekyl-engine-core/…/stake_engine/claim.rs:337,484` | sign | claim / emission payload hash | **no** — bare hash |
| `shekyl-ffi/src/legacy_core.rs` at `ac3836de90` (line 157) (`shekyl_pqc_sign`) | sign | raw FFI `message` | **no** — bare, arbitrary |
| `shekyl-ffi/src/legacy_fcmp.rs` at `ac3836de90` (line 734) | verify | FFI `msg` | **no** — bare |
| `shekyl-ffi/src/archival_ffi/serve_credit.rs` (the verify export deleted, `DEL-008`; the preimage is `shekyl-archival-retention`'s) | verify | `response.signature_preimage()` | yes — `shekyl/archival-serve-credit-response-v1` |
| `shekyl-daemon-rpc/src/submit/verifier.rs` at `2909b1b5aa` (lines 885,901) | verify | `payload_hash` (consensus) | **no** — bare hash |
| [emission_verify.rs at the review revision](https://github.com/Shekyl-Foundation/shekyl-core/blob/486f5a721eece6697c9d130461526796a263db37/rust/shekyl-archival-retention/src/emission_verify.rs#L764) | verify | `msg` | **no** — bare |

Scheme-2 multisig (`multisig.rs:368–382`) *composes* the combiner — M
independent parallel hybrids over the same caller-supplied message — so its
verification semantics change with zero edits to `multisig.rs`. The
`scheme_id` discriminator lives only in the container encoding: the same
message signed under scheme 1 and scheme 2 has **identical signing input**
(cross-scheme confusion, a genuine weakness — see SA-R-5).

### 1.3 Signing and verification boundary

- No C or C++ calls the hybrid scheme; the tree has no first-party C or C++
  (`scripts/ci/check_no_first_party_c.py`). Signing is Rust-only (rule 36):
  the spend signer is `sign_pqc_auth_for_output`
  (`rust/shekyl-crypto-pq/src/output.rs`), driven by `shekyl-tx-builder`.
- The consensus consumers are verify-only: the validator's CEN-I18
  (`rust/shekyl-chain-rules/src/rules/proofs.rs`) and the submit path's
  `verify_pqc_auth_slot` (`rust/shekyl-daemon-rpc/src/submit/verifier.rs`),
  both through `verify_pqc_auth` (`rust/shekyl-crypto-pq/src/signature.rs`),
  which reads `scheme_id` as a dispatch discriminant. The message is the
  input's `SigningPayloadHash`, 64 bytes, derived by `shekyl-wire`
  (`Transaction::pqc_signing_payload_hashes`). That preimage covers the auth's
  header (`auth_version ‖ scheme_id ‖ flags ‖ len ‖ pk`; `shekyl-wire`
  `transaction.rs`), so the scheme is bound by the signature even though the
  verifier reads it as a discriminant.
- `verify_pqc_auth` owns `SCHEME_DOMAIN_PQC_AUTH_TX`. The emission signers
  own theirs (`sign_emission_claim`, `sign_emission_backing_for_output`).
  The spend signer `sign_pqc_auth_for_output` takes the domain its caller
  passes, and `shekyl-tx-builder` passes `SCHEME_DOMAIN_PQC_AUTH_TX`
  (SA-R-2).

### 1.4 Blast-radius facts for the nested conversion

- **Nothing fails to compile; everything changes at runtime.** `CANONICAL_LEN`
  stays 3385, every parser/DoS ceiling/C++ length pin is untouched — old and
  new signatures are byte-indistinguishable on the wire except via
  `HYBRID_SIG_VERSION` (`signature.rs:19`), which is why SA-R-4 makes the
  version byte the security boundary.
- Two committed KAT fixtures pin real, cryptographically **verified** hybrid
  signature bytes with no stored secret key
  (`gate2_serve_credit_kat.rs:605`, `gate4_lifecycle_kat.rs:268`); they must
  be regenerated via their `#[ignore]`d writers. All other pinned signature
  bytes in the tree are structural anchors (parse-only, never verified).
- `transfer_e2e_iai.rs:130–142` **inlines** the two parallel sign steps by
  design; after conversion it must be reworked or it silently benchmarks the
  wrong construction.
- `shekyl-archival-retention/src/wire.rs:24` hardcodes `3385` instead of
  aliasing `CANONICAL_LEN` — the one place the single-source discipline was
  missed; fixed in PR-SA-2.
- The genesis blob must be **checked** (not assumed) to carry no hybrid
  signature bytes, so the geblock byte-compare gate is unaffected.

### 1.5 RNG audit (workspace-wide, 2026-08-09)

Verdict: **INCONSISTENT-ONLY** — no test-double RNG, dummy RNG, or
deterministic seed is reachable from any production key/nonce/signing path;
every generic `<R: RngCore>` seam is closed by an OsRng (or OsRng-seeded
ChaCha20) production wrapper. Findings:

| # | Sev | Site | Finding | Disposition |
|---|---|---|---|---|
| F-1 | **High** | `shekyl-proofs/src/dleq.rs:95` | bare `Scalar::random(OsRng)` nonce protecting the full output spend scalar (`x = ho + b`); the sibling Schnorr in the same reserve-proof flow is hedged | **PR-SA-1**: hedged nonce binding every challenge input |
| F-2 | Med | same | `fill_bytes` panic surface contradicting the schnorr.rs fail-safe stance | fixed by F-1 |
| F-3 | Med | `shekyl-fcmp/src/frost_sal.rs:116` | FROST session-nonce ChaCha seed unwiped | **PR-SA-1**: `Zeroizing` |
| F-4 | Med | `shekyl-wallet-rpc/src/lifecycle.rs:533,543` | mnemonic/seed-hex as plain `String` (genesis-tool wraps the identical values) | **PR-SA-1**: `Zeroizing` through `SeedBackup` |
| F-5 | Low | `shekyl-fcmp-proofs/…/membership_only.rs:85` | `fill_bytes` panic inside an already-hedged construction | **PR-SA-1**: `try_fill_bytes` + zero fallback (policy restated locally — the crate does not depend on shekyl-crypto-pq) |
| F-6 | Low | `shekyl-crypto-pq/Cargo.toml` | fips204 not exact-pinned despite the identical `DummyRng { fill_bytes = unimplemented!() }` hazard as fips203/205 | **PR-SA-1**: `=0.4.6` + rationale |
| F-7 | Low | `signature.rs:255`, `kem.rs:157` | test-oriented `keypair_generate` trait impls un-gated (risk: non-derived keypair wired into a wallet) | **→ PR-SA-2** — the same trait's `sign`/`verify` signatures are being rewritten there (domain parameter), so every call site is touched once, not twice. Rule-119 bundling by validation surface, recorded here so it cannot silently drop. |
| F-8 | Info | workspace | ~30 direct OS-RNG touch points, no common seam | **PR-SA-1**: `shekyl-crypto-pq::rng` owns the hedged-entropy failure policy (`hedged_fresh32`); key-material draws deliberately stay fail-loud at call sites — see the module docs for the two-policy rationale |

---

## 2. Ratified rulings (2026-08-09)

**SA-R-1 — nested combiner, and `verify` returns `Result<()>` (fail-closed by
type).** `HybridEd25519MlDsa` becomes PQ-inner / Ed25519-outer:
`σ_pq = MLDSA.Sign(H_dom(preimage), ctx="")`,
`σ_ed = Ed25519.Sign(H_dom(preimage) ‖ σ_pq)`. Fails-closed rationale carried
from SM-R-3 into the docstring (a degenerate implementation fails to verify
rather than verifying insecurely), so the nesting order cannot be flipped for
convenience later. No wire-format, size, or schema change — only the
computation and therefore the bytes' meaning.

**Preimage width (review hardening, 2026-08-10): `H_dom` is
`cSHAKE256-64` — 64 bytes, not 32.** The digest is the *signed content*, so
its collision resistance bounds the whole scheme's unforgeability against a
counterparty who influences message bytes (a multisig payload proposer,
attacker-influenced tx/challenge content): at 32 bytes a same-domain collision
costs ~2^128 classically, below ML-DSA-65's Category-3 (192-bit) target and an
external-prehash dependence the v1 construction (ML-DSA hashing the full
message internally with the key) did not have. FIPS 204's HashML-DSA pairs
ML-DSA-65 with ≥384-bit digests for exactly this reason; 64 bytes restores
2^256. Landed inside PR-SA-2 before v2 ever shipped, so **no version bump**:
the version byte discriminates *shipped* constructions, and no v2-32 signature
exists outside the PR branch's own regenerated fixtures.

**The verify return type changes from `Result<bool, _>` to `Result<(), Error>`
— this is the highest-leverage line in the round.** `Result<bool>` is what
*created* F1 (§2.1): it makes "verification failed" (`Ok(false)`) and
"verification errored" (`Err`) two different falsy-looking values, and one
call site in six read them wrong and accepted invalid signatures. `Result<()>`
makes the accepts-invalid shape **unrepresentable** — there is no `Ok(false)`
to fall through on; every call site becomes `verify(…)?` or an explicit `Err`
match. F1 is the symptom, the return type is the cause, and this rewrite makes
the class extinct. The trait docstring states the fails-closed property so no
future edit "helpfully" restores a boolean return. **Atomic with SA-R-2:** the
`Result<()>` change and the domain parameter both alter the trait signature, so
they are one trait edit and one sweep of all six verify sites plus the FFI
twins — never split.

**SA-R-2 — domain separation moves into the scheme, distinct string per
context.** `sign`/`verify` gain a required domain parameter; a caller cannot
pass a bare message. The per-surface assignment is §2.1 (ratified). At the FFI
boundary the export becomes context-specific with the domain constant
Rust-owned (§1.3); the test-only generic sign export either takes the mandatory
domain or moves behind the test surface.

**Principle (ratified, write into the house rules):** a domain string separates
one signing context from all others; two different *layers* signing related
data are two contexts and get two strings. Reusing an inner-hash customization
as the outer scheme-level domain would create a standing proof obligation (that
the inner and outer input shapes can't cross-parse) in exchange for saving one
constant — a false economy. **Mint a distinct `…-scheme-v1` string per surface,
including for any surface added later**, and skip the collision analysis
entirely.

**SA-R-3 — ctx pin.** ML-DSA ctx stays `""`, pinned by a KAT that fails if a
non-empty context is supplied (the message-signing treatment).

**SA-R-4 — `HYBRID_SIG_VERSION` 1→2, and the version check is the security
boundary.** Wire length does not move, so the version byte is the only thing
distinguishing an old parallel signature from a new nested one. The check is
structural in the verify path — rejected before the combiner runs, not
advisory. Pinned by a negative-control KAT feeding a v1-tagged parallel
signature and asserting rejection, backed by **one frozen v1 fixture that is
never regenerated** (the live fixtures regenerate with the code and can only
attest the current construction). Pre-genesis there are no persisted
signatures; after genesis this would be a hard fork on a bonded
settlement-bearing surface — zero cost now, unpayable later.

**SA-R-5 — scheme id enters the signed preimage.** `preimage =
H(domain ‖ scheme_id ‖ message)`, closing the cross-scheme confusion in §1.2.
Folded into PR-SA-2 (scheme-2 verification is already changing; a second
migration of the same consensus surface for an already-identified defect would
violate the atomic-cutover discipline).

**SA-R-6 — persona lifecycle enforcement is wallet-level.** Consensus-level
rejection would put a permanent retirement-history state obligation on every
verifier to prevent a self-inflicted harm (re-binding a retired `p_slot`
clusters the operator's own personas onto their own principal; no third party
is harmed). The wallet tracks a **monotonic high-water mark** on `p_slot` and
never offers a used or lower slot for binding — and the mark is
**scan-derivable, not merely cached**: a restored-from-seed wallet
reconstructs it by walking the chain for bond posts under its derivable
persona ids and taking the max. A stored counter alone resets to zero on
restore and re-offers slot 0 on exactly the path where the operator is
recovering rather than paying attention. Both halves are the ruling.

*Amended 2026-12-24 (Rick; [`V3_WALLET_DECISION_LOG.md`](../V3_WALLET_DECISION_LOG.md),
"A persona id joins once").* The reasoning above is superseded and the
wallet half stands. Consensus does refuse a second join for a persona id
(CEN-J14 over SI-19) and does keep that state: no post deletes a bond
record. The registered exit outputs rest on the refusal
([`REGISTERED_EXIT_OUTPUTS.md`](REGISTERED_EXIT_OUTPUTS.md), REO-D6). The
wallet's mark keeps its own reason: a reused slot links the operator's
personas, and an honest wallet never reaches the refusal.

---

## 2.1 SA-2 domain assignment — six surfaces (ratified 2026-08-09)

The pre-cut census collapsed the nine call sites to **six signing surfaces**
(one key signs several). Two findings lead, then the surface table and the
per-surface constant.

### Two findings the census produced

**F1 — accepts-invalid-signatures bug (live, consensus path).**
`serve_credit.rs` gates verification on `.is_err()`. Because `verify` returns
`Result<bool>`, a well-formed signature under the *wrong key* returns
`Ok(false)`, `.is_err()` is `false`, and the function falls through to
`VERIFY_OK`. It is the only verify site in the tree with this shape; the other
five are `Ok(true)`-gated. Reached from live C++ (`blockchain.cpp:5462`).
**Subsumed by SA-R-1's `Result<()>` rewrite** — when that site becomes
`verify(…)?` the bug is fixed by construction — carried in PR-SA-2 (the note to
land it standalone on #426 is stale; #426 merged). Regression test is a
**wrong-key** signature asserting rejection (a malformed-signature test passes
on the broken code and proves nothing).

**F2 — surface B is a *preimage* choice on an already-occupied slot, not a
missing signature. Deferred to its own reconciliation round; out of SA-2.**
The first-pass framing ("wire a signature field onto `BondPost`") was **wrong on
two counts**, both verified at source:

- **`bond_spend_pk` is already bound at consensus.** It lives in the `BondPost`
  vin (`transaction.rs:636`); the vin is in `TxPrefix`; surface A's payload hash
  is `varint(TX_VERSION) ‖ TxPrefix::write ‖ …` (`transaction.rs:1435`);
  consensus verifies that hash under P's key (`verifier.rs:885`) and ties the
  bond auth to P's declared identity (`bond_auth.hybrid_public_key !=
  bond.hybrid_public_key` → reject, `verifier.rs:316`; `p_canonical_id`
  derivation checked `verifier.rs:304`). The binding claimed "absent" is present.
- **The design forbids an on-vin signature blob.** `ARCHIVAL_BOND_GATE4.md:308`:
  bond authorization is *transaction-level `pqc_auths[]`*, "not an on-vin
  signature blob" — and a signature over `tx_prefix_hash` cannot live inside the
  prefix it signs (circular). There is no field to add.

The bond vin's `pqc_auths` slot **already exists, is occupied, and is verified**.
Today it signs the **generic** surface-A payload hash (`bond.rs:313-315`); the
design (`gate4:311-313`) specifies it sign the **domain-separated**
`signature_preimage` (`shekyl/archival-bond-post-v1`) — which the discarded S1
signature computes. So the real question is neither "wire" nor "delete" but
**which preimage the existing slot signs.** That is its own round (below); it is
a Rust + C++ verify-path change with **no wire-layout change and no `TX_VERSION`
bump**, so folding it would break SA-2's C++-byte-identical property — the very
property that makes SA-2 reviewable as one consensus change.

**In SA-2:** the bond slot rides surface A's new `shekyl/pqc-auth-tx-v1` tx-domain
like every other auth (no bond-specific behavior). S1 and `signature_preimage`
were **retained, inert, under a named rule-21 reopen** (§2.2) — S1 compiled by
passing a bond-post scheme constant to the mandatory-domain trait; its fate was
the reconciliation round's to decide. The marker was mandatory: an inert domained
signer with no consumer is the dead-field class the round deletes, and without
the reopen the next audit re-runs the Pin-1 mistake — sees a discarded domained
signature and argues to wire it.

**Resolved in SA-2b (see §2.2):** the replay analysis found the generic surface-A
slot forecloses the cross-role replay, so **generic won** and S1 +
`signature_preimage` + `SCHEME_DOMAIN_BOND_POST` were **deleted**. The rule-21
reopen is discharged.

## 2.2 Bond-preimage reconciliation — RESOLVED in SA-2b: generic wins, S1 deleted

**Ruling (PR-SA-2b).** The bond vin's `pqc_auths` slot signs the **generic
surface-A whole-tx payload hash**. S1 (`shekyl-archival-bond-builder`),
`ArchivalBondPostVin::signature_preimage` (`bond_wire.rs`, domain
`shekyl/archival-bond-post-v1`), `BOND_POST_SIG_CUSTOMIZATION`, and
`SCHEME_DOMAIN_BOND_POST` were **deleted**. The parked path signed a strict
subset of what surface A already signs and was **verified by no production
verifier** — a domain-separated preimage that no one checks is the dead-field
class the SA round exists to remove.

The reopen criterion this round discharged was:

> **Reopen:** does the bond vin's `pqc_auths` slot sign the generic surface-A
> payload hash (code) or the design-specified domain-separated `signature_preimage`
> (`gate4:311-313`)? **Delete S1 + the preimage if generic wins; activate them
> (redirect the slot + verifier special-case) if design-aligned wins.**

**The load-bearing question was a security property, answered at the call graph —
verified, not inherited** (the Pin-1 error was inheriting an
"already-bound-therefore-redundant" claim instead of checking it): **can a
bond-post auth under P's key be replayed as an emission-prefix auth under P's
key, or vice versa, given both ride the generic surface-A path under the same
key?** Both are tx-domain-separated (`shekyl/pqc-auth-tx-v1`) but distinguished
from *each other* only by prefix **content**, not by scheme domain.

**Replay analysis — cross-role replay is structurally foreclosed.** The
surface-A payload hash is `varint(TX_VERSION) ‖ TxPrefix::write ‖ …`, and
`TxPrefix::write` emits each vin's **type tag** before its body — `0x03` for a
bond post, `0x04` for an emission input. The tag is inside the signed bytes, so a
signature produced over a bond-post prefix cannot verify against an
emission-prefix payload (the tags differ ⇒ the hashes differ ⇒ the signature
fails). The whole-tx hash binds **strictly more** than the deleted bond
preimage did — but be precise about the differential: the deleted preimage's
*first input field was `tx_prefix_hash`* (plus `p_canonical_id`, `post_kind`,
`bond_spend_pk`, holdings, and the amount fields directly), so it already bound
every vin type tag *transitively* through the prefix hash. What the bond
preimage genuinely never carried is what makes surface A the strict superset:
the `ct_base` blob (fee and `reference_block`, the curve-tree anchor), the
**prunable hash** (the FCMP++ proof and pseudo-outs), and the per-auth key-hash
list. Generic wins; the domain-separated preimage adds no separation surface A
does not already provide, and activating it would have added a verifier
special-case for zero security gain. The arm was chosen by the replay analysis,
not by which was less work.

### The six surfaces

| # | Surface | Sign | Verify | Scheme-level domain (ratified) |
|---|---|---|---|---|
| A | Tx per-input PQC auth (payload hash) | bond / emission-prefix / spend (via `sign_pqc_auth_for_output`) / C++ wallet | submit verifier, scheme-2, **C++ `tx_pqc_verify`** | **`shekyl/pqc-auth-tx-v1`** — the only undomained surface today; the load-bearing add |
| B | Archival bond-post vin (rides surface A) | bond slot signs surface-A hash (`bond.rs:313`) | submit verifier / C++ `tx_pqc_verify` (as surface A) | **`shekyl/pqc-auth-tx-v1`** (same as A). Slot-preimage choice **resolved in SA-2b: generic wins**; S1 + `signature_preimage` + `SCHEME_DOMAIN_BOND_POST` deleted (§2.2) |
| C | Emission auth — claim | `claim.rs` claim | emission_verify claim leg | `shekyl/archival-emission-claim-scheme-v1` |
| D | Emission auth — backing | `claim.rs` backing (`sign_pqc_auth_for_output`) | emission_verify backing leg | `shekyl/archival-emission-backing-scheme-v1` |
| E | Attestation countersignature | `shekyl-p-serve` (signer lands with `SF` (a); none in-repo at ratification) | `verify_pass_countersignature` ← C++ | `shekyl/archival-attestation-scheme-v3` — **v1 RETIRED 2026-09-13** by `SF-D8` (a0), when the message became the decoded request header ‖ route id; **v2 RETIRED 2026-10-04**, when it gained the nonce-salted delivery digest: `nonce[32] ‖ anchor_height_le[8] ‖ anchor_hash[32] ‖ shard_id_le[8] ‖ delivery_digest[32]`. The string moves with the message (`CRYPTO_DOMAIN_REGISTRY.tsv`); no chain carried a v1 or v2 signature |
| F | Serve-credit response | none in-repo | serve_credit (F1) | `shekyl/archival-serve-credit-scheme-v1` (assignable unilaterally) |

Distinct `…-scheme-vN` per surface (SA-R-2 principle; every surface is at
`v1` except E, rotated to `v2` by `SF-D8`), including the four that
already carry an *inner* cSHAKE customization — the scheme-level domain is a
separate layer and gets its own string. Surface A's domain lives **inside the
Rust scheme**, so the signing preimage does not move — the wrap is Rust-only.
That preimage has one derivation, `shekyl_wire::PqcSigningPreimage` (since
2026-09-25, E6 slice 6 commit 7: the C++ assembly `get_transaction_signed_payload`
is deleted and the daemon calls `shekyl_tx_pqc_signing_payload_hashes`; the
former C++/Rust differential pair is now a captured KAT,
`pqc_signing_preimage_v1.json`). F has no in-repo signer, so its constant is
assignable now with the KAT writer the only lockstep. E's was assignable the
same way until `SF-D8` (a0) landed its verifier and armed pinned vector
(2026-09-13); the string is now pinned by
`attestation_pass_countersignature_v3_pinned.json` and
moves only with a regeneration recorded in the decision log.

### Census corrections folded as facts

- `claim.rs` backing (surface D) was a missing sign site in the first pass.
- **Scheme-2 multisig has no production signer in-repo** — SA-R-5's
  scheme-id-in-preimage lands on verify + container + tests only. The preimage
  binds the *hybrid* scheme id (the `HybridEd25519MlDsa` constant, 1 for both
  single and multisig participants), so over the same raw message a single-sig
  signature and a multisig participant signature would be byte-identical
  **without a distinct domain**. Multisig participants therefore sign and verify
  under a **distinct** `SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG`
  (`shekyl/pqc-auth-tx-multisig-v1`), separating the two contexts at the scheme
  level. The consensus tx path *also* separates them structurally
  (`PqcAuth::header_write` writes the container `scheme_id` 1 vs 2 into the
  signed payload), but that is a caller-side property of the tx builder — the
  scheme owning its own separation is what closes the standalone `verify_multisig`
  path where a caller could pass a bare payload. **Process note:** this multisig
  domain was briefly reverted (mistaking the caller-side tx-path binding for
  scheme-level closure, to accommodate C++ multisig tests that produced
  participant signatures through the single-sig FFI); the revert was itself
  reverted — the correct fix is the distinct domain plus a genuine
  multisig-participant signing path for the tests
  (`shekyl_pqc_sign_multisig_participant`, test-support FFI; a cross-domain
  rejection negative control pins the separation in `multisig.rs`).
- The emission tx carries **three** hybrid signatures from the claim path
  (A prefix-auth, C claim, D backing) — distinct messages, distinct domains.
- The §1.2 census row `shekyl-ffi/src/legacy_fcmp.rs` at `ac3836de90` (line 734)
  (`shekyl_emission_hybrid_auth_verify`) is **retired in PR-SA-2**, not
  domained. It was the PR-E1 per-auth primitive; its header contract claimed
  both emission roles ("Auth-B backing, Auth-P pseudonym") but its shape was
  backing-only (mandatory leaf gate, one domain) — serving the claim role
  through it would have hardcoded the wrong domain, a latent Rust-vs-C++
  consensus divergence. It had **no production C++ caller**: C-1's only entry
  is the coarse `shekyl_emission_vin_verify`
  (`blockchain.cpp` connect arm), whose Rust body
  `emission_verify::emission_vin_verify_auth` verifies both roles under their
  ratified per-role domains (C claim / D backing) and pins the
  leaf-gate-before-signature order (`emission_verify_kat.rs`). Deleting the
  duplicate verify path, rather than domain-patching it, is the rule-15 fix:
  one verify path per surface, nothing to drift.

### F-7 disposition (Pin 5, ratified)

Drop `keypair_generate` from the trait (SA-R-1/2 rewrite the trait anyway, so
its callers migrate once). Resurface as an inherent constructor behind a
`test-utils` feature, **renamed `generate_ephemeral_keypair_for_tests`** — the
rename is load-bearing, the old name read as a production API. Keep the FFI
keypair export for the C++ test suite but **structurally gate it if the build
can express it** (`#ifdef SHEKYL_TEST_SUPPORT` around the declaration, or
test-harness-only link surface) — a header comment does not bind a C++ caller,
link-time absence does. Comment is the fallback only if the build system can't
express the gate cleanly.

---

## 2.3 SA-R-7 — untrusted numeric conversions (RATIFIED 2026-08-14)

**Ratified 2026-08-14 after the completeness check the ratification was
conditioned on.** The reviewer's challenge — "the rule can't be 'codify
what's now enforced' if a sibling of the fixed bug is still live two files
over" — drove a full `with_capacity` census of the FFI crate (30 sites),
which settled a distinction the rule now encodes:

- **Wire-embedded counts** (parsed from *inside* a relayed blob, promising
  elements with no buffer behind them): the dangerous class.
  `parse_prove_witness`'s three counts were the **only** instances — fixed
  cap-before-reserve, pinned by test.
- **ptr+len ABI-pair counts** (the count *is* the declared length of an
  accompanying caller-provided buffer — `emission.rs` pairs/ids, the
  verify-path `ki/po/pqc` counts, FROST/relay spans): a hostile value here
  is a broken caller contract (UB at the slice, allocation or no
  allocation), and the sites carry `checked_mul` + `isize::MAX` guards so
  overflow cannot desync the byte length from the element count. One
  uniformity gap found and fixed in the census:
  `shekyl_fcmp_outputs_to_leaves`'s unchecked `count * 128`.
- **`.len()`-derived counts** (incl. division-derived like
  `scalars_len / 32`): bounded by materialized bytes, safe by construction.

The SA-6 scope row owed "one clamp/reject/None ruling" for casts on untrusted
input. The census (2026-08-14, full workspace: 298 non-test numeric `as`
casts across the exposed crates, 4 in scope) found the question is mostly
**already answered and lint-enforced** — the workspace `Cargo.toml` denies
`cast_possible_truncation` / `cast_sign_loss` / `cast_possible_wrap` /
`cast_precision_loss` / `cast_lossless`, the decode crates
(`shekyl-portable-storage`, `shekyl-levin`, `shekyl-rpc-transport`) contain
**zero** numeric casts by discipline, and no clamp exists anywhere in the
tree. The ruling therefore codifies the status quo and closes the two holes
the census actually found:

1. **Lossy numeric conversion on untrusted input: REJECT.** `try_from` into
   the surface's existing refusal idiom — `Option`/`None` on parser paths, a
   typed error on RPC/verify paths. Never clamp, never saturate: a clamped
   wire value silently re-writes what the peer said, which is how a
   truncation becomes a consensus or accounting divergence. (Clamping would
   be the *novel* act in this tree; nothing does it today.)
2. **A count that sizes an allocation is bounded before the reserve, even
   when the cast is lossless.** `u32 as usize` is widening on every
   supported target, so the cast lints structurally cannot see this class —
   the bound is the bytes that must back the elements (or a domain cap),
   checked before `Vec::with_capacity`. Canonical patterns:
   `attestation_wire.rs` (cap before the length multiply),
   `shekyl-fcmp/proof.rs` (`num_inputs` arity cap). The census's one open
   instance — `shekyl-ffi::parse_prove_witness`, where a hostile 4-byte
   count could reserve up to ~412 GB and abort the C++ host on allocation
   failure — is fixed in this PR with the same pattern and a pinned
   refusal test.
3. **The gate must be real where it applies.** Crate-root `#![allow]` of
   the cast lints is forbidden — a crate-root allow silently overrides the
   workspace deny (verified empirically: `shekyl-ffi`, the crate ON the C++
   trust boundary, was fully opted out and its six site-level allows were
   dead letters). Site-level allows only, each with a one-line
   value-preserving rationale (lo/hi splits, masked bytes, enum
   discriminants, bounds-checked-immediately-above). And every crate that
   touches untrusted input inherits `[lints] workspace = true` — the census
   found four that did not (`shekyl-daemon-rpc`, `shekyl-wallet-rpc`,
   `shekyl-cli`, `shekyl-relay`; `-D warnings` in CI cannot enable an
   allow-by-default lint, so these were ungated). Both holes closed in
   this PR.

**Enforcement degrees (stated honestly, per the ratification):** clause 1
(reject on lossy conversion) is **lint-enforced** — the workspace cast deny,
now inherited by every untrusted-input crate; clause 3 (no crate-root
cast-allows) is **structurally enforced** — narrowed to reviewed site
allows; clause 2 (cap-before-reserve) is **helper-enforced at the live
sites, gate-pending** — `legacy_util::bounded_capacity` is the reservation
seam; `parse_prove_witness` (leaf-chunk, C1/C2 layer counts, and
sibling counts) routes through it. A source-scan gate forbidding raw
`with_capacity` on a non-`.len()`-derived, non-const argument is still
the conventions-tail residual.

**Filed residual (the ratification's one remaining condition): the
cap-before-reserve source-scan gate.** The `bounded_capacity(count, stride,
remaining_bytes)` helper landed in this review round. Still owed: a gate
(source-scan test or grep) forbidding raw `with_capacity` on a
non-`.len()`-derived, non-const argument in the FFI boundary crates — the
cap must derive from the message's own bounded size, never a global
constant — and the same gate polices raw `std::slice::from_raw_parts`
outside `slice_from_ptr`. **LANDED with the conventions tail**
(`feat/sa-rt-round-close`): the FFI boundary ratchet
(`shekyl-ffi/tests/ffi_boundary_ratchet.rs`) pins raw `from_raw_parts`
and raw `with_capacity` per file in both directions, the seam helpers
are `RULE_40_FFI_DISCIPLINE` obligations, and the pipefail convention is rule
`46-shell-gate-exits` (five exhibits by close). Clause 2 is now
enforced, not remembered; the residual is discharged and the round
closed.

---

## 3. PR decomposition (genesis-freeze ranked)

| PR | Contents | State |
|---|---|---|
| **PR-SA-1** | RNG alignment: F-1…F-6 + F-8 seam; this round doc; index registration | **MERGED #426 (merge `69857ab9f`); archived `archive/feat/sa1-rng-alignment-2026-08-09`** — carried a user review round (`d7e3bac7f`: binding tests, seed-export hygiene) |
| **PR-SA-2** | Nested combiner (SA-R-1 incl. `Result<()>` rewrite / R-2 / R-3 / R-4 / R-5); §2.1 six-surface domains (bond slot rides surface A's `shekyl/pqc-auth-tx-v1`; **surface B is §2.2, out of SA-2** — S1 + `signature_preimage` parked inert under rule-21); SA-R-4 version check placed by the **six-path parse-from-canonical enumeration** (precondition of the trait rewrite; check goes uniformly at parse or in `verify()`, never per-path); F1 (subsumed by `Result<()>`) + wrong-key regression; F-7 disposition; fixture regeneration + frozen v1 negative fixture; iai bench rework; `wire.rs` `3385` aliasing; FFI context-specific exports; RELEASE_CHECKLIST rows; genesis-blob no-hybrid-sig check. **C++-byte-identical** (no wire/`TX_VERSION` change) | pending — solitary review round |
| **PR-SA-2b** | Bond-preimage reconciliation (§2.2): resolved the P-role replay question at the call graph — the surface-A whole-tx hash (incl. the vin type tag) forecloses cross-role replay, so **generic won**. Deleted S1 + `signature_preimage` + `BOND_POST_SIG_CUSTOMIZATION` + `SCHEME_DOMAIN_BOND_POST`; KAT surfaces 7→6. No wire change; no verifier special-case needed | **DONE** |
| **PR-SA-3a** | Consensus leaf-hash SSOT: `PqcLeafScalar::from_pqc_public_key` wraps `hash_pqc_public_key`; retired dual `DOMAIN_PQC_LEAF` + dual Blake2b/wide_reduce; pinned pre-dedup KAT (empty / 1-byte / full ML-DSA-65 / all-`0xff`). No wire change. *(Superseded 2026-09-14 by `PL-D3`: the leaf hash and its KATs are retired; the single source is now `pqc_key_scalar` / `PqcKeyScalar`, pinned by `PQC_KEY_SCALAR_KAT.json`.)* | **MERGED #436** |
| **PR-SA-3b** | Domain registry: single-source [`CRYPTO_DOMAIN_REGISTRY.tsv`](CRYPTO_DOMAIN_REGISTRY.tsv) census of every production domain string by **mechanism** (not a flat all-pairs collision test — that is a category error, §5); **per-mechanism** distinctness test (`shekyl-crypto-pq/tests/domain_registry.rs`, mech-2 keyed by `salt\|info`) with pinned per-mechanism census counts (the ONLY count copy — TSV headers and prose defer to it) and **test-domain segregation** (test-only rows machine-checked disjoint from production identities per mechanism); CI gate (`scripts/ci/domain_registry_gate.sh`) with comment-stripped row-presence + exact `const <name>:` binding + comment-stripped entry-point count-pins on always-domain mechanisms (cSHAKE / FROST) + frozen-doc cross-check, **anchored on call sites, not the `shekyl/` prefix** (§3.1) — honest scope: new unregistered domains in general-purpose mechanisms (HKDF/Blake2b/keccak/SHA3-256) are a review duty, not a false gate guarantee; frozen consequence markers (mech-3 FROST into [`FROZEN_DOMAIN_SEPARATORS.md`](../FROZEN_DOMAIN_SEPARATORS.md), naming the per-seam break); TSV-only changes run the distinctness test (Rust workflow path re-include); through-line invariant written as a rule (§5); error-band pointer (§6). Mutates **zero** domain values. **Feeds the CBOM domain section.** | **MERGED #438** (carried a review round: `PRODUCTION_PINS` single-count, comment-stripped gate, tab-safe delimiter, frozen-doc cross-check, `signable_header` deleted for zero callers with the B2 forward-guard relocated to `sender_sig`) |
| **PR-SA-3c** | `SNAPSHOT_ID_CUSTOMIZATION` (`refresh.rs`) retargeted `cn_fast_hash` → cSHAKE256 with the domain as customization (`shekyl/snapshot-id-v1`); this **does** change a domain's bytes — permitted because `SnapshotId` is a wallet-internal reservation-staleness token (no `Serialize`, absent from `shekyl-engine-file`, never wire/cross-node — verified at the call graph), so it is a fresh mint, not a re-spelling (§5). Regression test re-cast to vary the cSHAKE customization; registry row moved mech 5 → mech 1, count-pins + dated snapshots updated; `STAGE_1_PR_5_PENDING_TX_ENGINE.md` §segment-2g marked superseded. No persisted-state change (no rule-142 bump). | **MERGED #443** (carried a review round: `SNAPSHOT_ID_DOMAIN`→`SNAPSHOT_ID_CUSTOMIZATION` rename, the domain-separation test given an independent byte-oracle instead of reusing the production encoder, and the supersession sweep taken repo-wide) |
| **PR-SA-3d** | `cn_fast_hash` → `keccak256` rename (Rust-internal, byte-identical: 43 call sites across 14 files in 8 crates; the C ABI export keeps the name `shekyl_cn_fast_hash` so no C++ edit and the FFI export list is unchanged); crypto-hash module header already carries the Keccak-256-is-consensus-parity-only / cSHAKE-for-everything-new split, made consistent by the rename | **MERGED #446** |
| **PR-SA-4** | Dead persisted-field sweep (§7): a per-field writer/reader census over the 10 schema-snapshotted blocks + `WalletLedger` + the pscan / pending-post staking state. **Deleted** (no live writer *and* no live reader): `TxMetaBlock.attributes` (executing the ratified P3-5), `SyncStateBlock.{scan_completed, confirmations_required, trusted_daemon}`, `PFundingOutputRecord.tx_hash` (+ its dead transform-twin), `PendingEmissionClaim.{p_slot, claimed_epochs}`, `PendingDrain.p_slot`. **Kept, docstrings corrected** (named future vehicle or ratified retention): `creation_anchor_hash`, `scanned_pool_txs`, the SJ-DQ-1 full-row fields (`change_amount` / `SendRecipient.address` / `SendInputRef.amount`), `accruals`, `BondPostRecord.height`, `PFundingOutputRecord.epoch`, `RetiredPersonaRecord.{release,retired}_epoch`, `BookkeepingBlock.{primary_label, address_book}`. **Wired** (the tx_notes / PR-SJ-2 confirmation resolved to SJ-DQ-7): the dormant `tx_notes` annotation surface. Per-block version bumps + `WALLET_LEDGER_FORMAT_VERSION` 15→16; refuse-don't-migrate touches only the state-side payloads, never the `.wallet.keys` seed envelope. | **MERGED #450** (carried six review rounds: the durability contract moved into an `atomic_write_file` `Durability` return rather than a leaky applied-but-error variant; the `tx_notes` amplification vector closed structurally — `WalletLedger::set_note` membership precondition + `pub(crate)` write door + a txid-bound single-use `PriorNote` rollback token; the OpenAPI/module-doc contract aligned to the membership rule) |
| **PR-SA-5** | Persona lifecycle: SA-R-6 guard + scan reconstruction; ruling into `ARCHIVAL_P_DERIVE_V1` module doc + operator guide (no-rotation stated as a refusal, clustering rationale named). **Feeds the CBOM persona no-backstop row** — which resolved to a **surveyed negative** (no persona surface is ML-DSA-only; Auth-B is hybrid and the committed leaf hashes the full `HybridPublicKey`). | **in flight** (`feat/sa5-persona-lifecycle`, off dev) — review round closed two live SA-R-6 holes (arm #4 adopts chain-proven bonds instead of burning past them; arm #2 burns retired slots into the cursor before the destructive `retain`), corrected the CBOM row from a claimed exposure to a surveyed negative, and retired the false "bond posting is inert in production" premise the from-seed deferral rested on (`stake` RPC → `first_stake` → `persist_bond_record` is live) |
| **PR-SA-6** | CBOM close/formalize (see §4) + infra PQ posture (release-signing paragraph); untrusted-cast sweep + one clamp/reject/None ruling | **in flight** (`feat/sa6-cbom-close`) — CBOM close half done: §1 primitives+RNG and §2 six-surface tables transcribed with at-source re-verification, §4 (the curve-based ZK risk register §5 had cited before it existed) written, §6 closed with the audit-status column and the infra survey; the release-artifact signing gap (gitian publishes unsigned assets) filed as a rule-21 reopen with a `RELEASE_CHECKLIST.md` enforcement row; the four stale GATE6 C-1 "not-yet-landed" sites corrected to DISCHARGED (#277). **Untrusted-cast sweep DONE (census: 298 non-test casts, 4 in scope):** the one live finding — `parse_prove_witness` unbounded `Vec` reservations from C-ABI counts (up to ~412 GB, host-process abort on allocation failure) — fixed cap-before-reserve with a pinned refusal test; `shekyl-ffi`'s crate-root cast-allow (which silently overrode the workspace deny at the C++ trust boundary) narrowed to site-level allows with rationales; `shekyl-daemon-rpc`/`shekyl-wallet-rpc`/`shekyl-cli`/`shekyl-relay` wired into `[lints] workspace = true` (~100 latent lint sites fixed; every lossy cast surveyed proved construction-time value-preserving — no untrusted site needed conversion). Ruling codified as §2.3 **SA-R-7 — RATIFIED 2026-08-14** after the reviewer-driven completeness check (full 30-site `with_capacity` census; the backed-vs-unbacked count distinction encoded; one uniformity gap fixed — `outputs_to_leaves` unchecked multiply). `bounded_capacity` now owns the live wire-count reserves (leaf-chunk, C1/C2, sibling counts); filed residual: the cap-before-reserve **source-scan gate** (plus bare-`from_raw_parts` police) lands in the conventions tail, which is now the round's closing item |
| tail | House conventions (envelope-vs-payload version naming; panic-vs-Option rule; **SA-R-2 distinct-string-per-context**) → `.cursor/rules/`; **the SA-R-7 cap-before-reserve source-scan gate** (the `bounded_capacity` helper landed in the #470 review round; still owed: source-scan/grep forbidding raw `with_capacity` on a non-`.len()`-derived, non-const argument in FFI boundary crates, and the same gate policing raw `std::slice::from_raw_parts` outside `slice_from_ptr` — ~10 direct-call sites still re-own that bound; the round closes structurally only when this lands); **`set -o pipefail` / PIPESTATUS gate convention** (four pipe-exit-swallow instances this round, incl. the one that masked the #469 libm link break); FOLLOWUPS rewrap as its own mechanical commit | **DONE 2026-08-14 (`feat/sa-rt-round-close`)** — SA-R-7 pattern gate live as the FFI boundary ratchet (both-directions per-file pins; the `engine_file_ffi` clone — the second, after `wallet_envelope_ffi`'s in #470 — absorbed into the seam); pipefail → rule `46-shell-gate-exits` (with the SA-3b SIGPIPE trap recorded); SA-R-2 → rule 30, envelope-vs-payload naming → rule 142, refuse-never-panic + boundary reads/reserves → `RULE_40_FFI_DISCIPLINE`; FOLLOWUPS rewrap (13 stray plus-bullet wraps, content-equivalence verified). **The round closes with this row.** |

**Out of scope:** tx_extra canonical form (padding, ordering, duplicate tags,
tag-specific READ_LEN caps) stays in the **credit-wire lane** (PR-B2) — named
here so this round does not create a duplicate tracker.

### 3.1 Note for PR-SA-3b — the domain-style blind spot

The `shekyl/`-anchored census (~28 strings) is **not** the full set. Styles
already found outside it: `shekyl-reserve-proof-dleq-v1` (dleq),
`shekyl-pqc-leaf` (derivation — **SSOT after SA-3a**, no longer dual-defined),
`shekyl-kem-v1` (kem HKDF salt), `Shekyl FROST SAL v1` (transcript label),
`Shekyl FCMP++ MO nonce * v1` (Blake2b DSTs). A registry and CI grep gate
anchored on `shekyl/` alone would prove less than it appears — the exact defect
class this round exists to fix. The SA-3b sweep must enumerate by *mechanism*
(every cSHAKE customization, HKDF salt/info label, transcript label, and hash
DST), not by prefix.

**Verified in SA-3b (the enumeration by mechanism; dated snapshot, 2026-08-11,
incl. SA-3c — the checked copy of these counts is
`domain_registry.rs::PRODUCTION_PINS`):** the full production census is **93
distinct domain strings across the five mechanisms** (94 registered, including the
SHA3-256 micro-bucket), not ~28 — a 3.3× undercount by the prefix lens, which is
the measure of the blind spot. Distribution: mechanism 1 cSHAKE customization (25,
incl. the challenge-assignment domain merged mid-round by PR #435 — the round's
first live catch, the pin went stale against dev and the row was added at true-up
— and the `snapshot-id` domain SA-3c moved here from mechanism 5 on its
cn_fast_hash→cSHAKE retarget), mechanism 2 HKDF salt+info (8 salts + 33 distinct
infos), mechanism 3 FROST transcript label (4), mechanism 4 Blake2b DST (9),
mechanism 5 keccak/schnorr challenge DST (14) — those five sum to 93 — plus a
1-entry SHA3-256 direct-prefix micro-bucket (`shekyl-mlkem-chacha-seed` — a real
domain that sits outside all five, given its own bucket rather than silently folded
in), for 94 registered rows. 11 of the 93 are frozen-inherited (mech-3: 3;
mech-5: 8). The registry names its own
boundary: what it excludes (RandomX Argon salt, Tor SAFECOOKIE, `.onion`
checksum, file/wire magics) is rowed with a reason, because a silent omission is
the failure mode a registry exists to kill. The gate is anchored on the mechanism
entry point, never the spelling — `Monero Generator T`, `Shekyl FROST SAL v1`, and
`shekyl-pqc-leaf` share no prefix, and all three must be caught.

### 3.2 Fixed in PR-SA-1 while in the files

- `dleq.rs` `eprintln!` proof-byte dumps deleted (rule 50).
- `schnorr.rs` fresh-entropy draw migrated to the `rng` seam; its module docs
  now point at the seam as the policy owner.

---

## 4. The CBOM is accretive, not a final sweep (user directive 2026-08-09)

`docs/CRYPTOGRAPHIC_INVENTORY.md` — a **markdown design-doc** (user-chosen
form; can emit a CycloneDX JSON view later if a Phase-9 auditor asks), rule-91
maintained. It is **not** discovered at SA-6; it *accretes* as each PR does its
enumeration, so nothing is enumerated twice and it lands populated:

- **SA-1 (landed)** → the primitive-pin rows and the RNG-source map (the F-8
  audit *is* the RNG section: every OS-entropy touch point, the `hedged_fresh32`
  seam, the fail-safe/fail-loud split, every `<R: RngCore>` seam and its
  production closure).
- **SA-2** → the six-surface signing inventory (§2.1), keyed by which key signs
  which surface.
- **SA-3** → the domain / DST registry (by mechanism, §3.1).
- **SA-5** → the persona no-classical-backstop row + rule-21 reopen keyed to
  ML-DSA cryptanalysis.
- **SA-6** → close and formalize (primitive audit-status column, infra PQ
  posture), *not* discover.

Seed content already in hand (this round): ML-KEM-768 / ML-DSA-65 (fips203
`=0.4.3`, fips204 `=0.4.6`, fips205 `=0.4.1` — all exact-pinned, `DummyRng`
rationale, no external audit), Ed25519 (ed25519-dalek / curve25519-dalek),
SLH-DSA-192s (message signing, ACVP-conformant), the hash constructions
(cSHAKE256, Keccak-256 — `shekyl_crypto_hash::keccak256`, renamed from
`cn_fast_hash` in SA-3d; C ABI export keeps `shekyl_cn_fast_hash` — SHA-512,
Blake2b512), and
Bulletproof+ / FCMP++ (curve-based — the known, recorded, accepted non-PQ ZK
risk).

---

## 5. The through-line invariant — a live domain string's bytes are state, not style (RULE)

**Ratified as a standing rule (2026-08-10). Destined for `.cursor/rules/` (see the
tail row in §3); recorded here first because SA-3b is where it was needed.**

A **live** domain-separation string's *bytes* are consensus (or derivation) state,
not a naming convention. The registry [`CRYPTO_DOMAIN_REGISTRY.tsv`](CRYPTO_DOMAIN_REGISTRY.tsv)
contains strings in visibly inconsistent styles — `shekyl/pqc-auth-tx-v1`,
`shekyl-kem-v1`, `Shekyl FROST SAL v1`, `Monero Generator T`.
**That inconsistency is intended and permanent.** Each string is the exact input to
a hash or transcript whose output is verified — by a signature check, a curve-tree
membership proof, a key derivation, a FROST session. Change one byte — normalize a
`/` to a `-`, drop a version suffix, "align" the casing — and
the derived value moves: the signature no longer verifies, the leaf no longer matches
the tree, the restored wallet derives different keys, the multisig session cannot
complete. Nothing fails to compile; everything fails at runtime, silently, against a
counterparty or against already-persisted state.

So **"aligning" a live domain string's spelling is the KAT-remint error at consensus
stakes** — the same class as regenerating a pinned test vector to make a red test
green (the in-tree instance of this class is the frozen-points KAT,
`rust/shekyl-curve-generators/src/tests/frozen_points.rs`, which fails the moment a
generator DST byte moves). The correct response to an
inconsistent-looking live domain is to **leave it exactly as it is** and, if the
inconsistency is genuinely confusing, document *why the bytes are frozen* — never to
touch the bytes. This is the difference between a rename (an *identifier* change,
rule 93, always safe) and a domain-value change (a *state* change, never safe once
the value is live). The registry, the distinctness test, and the CI gate exist to
make an accidental "cleanup" of these bytes **fail loudly** rather than ship.

Corollary (frozen-inherited vs. Shekyl-live): a string carrying `"Monero"`
provenance is additionally a rule-93 **carve-out** — a rebrand sweep skips it (see
[`FROZEN_DOMAIN_SEPARATORS.md`](../FROZEN_DOMAIN_SEPARATORS.md)). A Shekyl-authored
live string (e.g. `Shekyl FROST SAL v1`) is *ours to version* but no freer to
*re-spell in place*: versioning means minting a new `…-v2` string alongside a
migration, never editing the `…-v1` bytes.

## 6. Error-band allocation — pointer, not a second table

The JSON-RPC error-band allocation (`-29000..-29099` lifecycle, `-29200..-29299`
refresh/rescan, `-29300..-29399` proofs *(reserved)*, `-29400..-29499` transfers,
`-29800..-29899` sign/verify message *(reserved)*) is **single-sourced** in
[`wallet_rpc.yaml`](../api/wallet_rpc.yaml) (the band map at its head, then each code
inline). **SA-3b introduces no new band and no new code**, so — by the very §5
discipline — it does **not** re-tabulate them here; a second copy would drift and
then lie. Recorded only as the crypto cross-reference the CBOM needs: the two bands
that surface *cryptographic* verify outcomes to a wallet client are `-29300` (tx /
reserve proof malformed or unprovable) and `-29800` (message signature malformed /
checksum-rejected / verify-failed). Consensus-level auth/verify failures (the six
SA-2 signing surfaces) are **not** in this band at all — they are transaction
rejections at the daemon/C++ boundary, not wallet-RPC errors, and the CBOM records
them under the signing-surface inventory, not here.

## 7. PR-SA-4 — the dead persisted-field census (evidence artifact)

The dead-field sweep is a one-time census, not a CI gate (rule-142 schema
snapshots already guard schema drift, and "every field has a reader" is not
mechanizable without theater). This table is the evidence: every persisted
field whose disposition was non-obvious, verified at the call graph.

**Definitions.** A **live writer** inserts non-default data on a production
path (not `::empty()` / a test constructor / a pass-through `BTreeMap::new()`).
A **live reader** is a consumer whose output or behavior changes with the
value (RPC/CLI/scan/consensus/balance/proof/version-gate) — *not* a
serialization round-trip, a `Debug` impl, an invariant set-membership check,
or a test. Surface = the 10 schema-snapshotted blocks + `WalletLedger` + the
pscan / pending-post staking state + the SWSP envelope.

### Deleted (no live writer AND no live reader)

| Field | Block | Why dead | Version bump |
|---|---|---|---|
| `attributes` | `TxMetaBlock` | untyped wallet2-lineage bag, ratified delete (P3-5) | `TX_META_BLOCK_VERSION` 2→3 |
| `scan_completed` | `SyncStateBlock` | never set true, never read; docstring claimed a UX consumer that did not exist | `SYNC_STATE_BLOCK_VERSION` 1→2 |
| `confirmations_required` | `SyncStateBlock` | zero non-test refs | (same) |
| `trusted_daemon` | `SyncStateBlock` | zero non-test refs | (same) |
| `tx_hash` | `PFundingOutputRecord` | re-derivation keys on `index_in_transaction` + ciphertexts; every needed tx hash recomputed fresh at the scan seam. Dead transform-twin `FundingOutputMatch.tx_hash` deleted with it (finishing-third) | `PSCAN_STATE_VERSION` 7→8 |
| `p_slot` | `PendingEmissionClaim` | every path keys on `persona` (`PCanonicalId`) | `PENDING_POST_VERSION` 6→7 |
| `claimed_epochs` | `PendingEmissionClaim` | dedup is one-live-claim-per-persona; sealed `tx_bytes` bind the epochs | (same) |
| `p_slot` | `PendingDrain` | keys on `persona` | (same) |

`WALLET_LEDGER_FORMAT_VERSION` 15→16 (rule-142 pairing for the two
WalletLedger-internal blocks). Refuse-don't-migrate; all bumps touch only
the state-side SWSP payloads (`.wallet` / `.wallet.pscan` / `.wallet.pending`,
rescan-regenerable), never the write-once `.wallet.keys` seed envelope.

**The bumps only refuse if they get to run** (review round, 2026-08-12).
Deleting `PFundingOutputRecord.tx_hash` removes a fixed 32 bytes from the
middle of a *repeated* record, shifting every following byte; postcard carries
no framing, so decoding a stale `.wallet.pscan` under the new declaration died
inside the codec (`bad varint`) before `check_version()` could name the
version. The user-visible answer was "your wallet is corrupt" on a wallet whose
keys and seed are intact — the exact diagnostic the refuse-don't-migrate
version bump exists to replace. `PScanState` was the reachable case (its own
file, its own version, nothing upstream to refuse first); `TxMetaBlock` and
`SyncStateBlock` had the same ordering but load behind the already-correct
`WalletLedger` bundle gate, so only a standalone caller could reach it.

Fixed as a class, not an instance: `shekyl-engine-state::version_gate` now owns
both the pre-decode leading-varint gate and the version comparison, and all
eight persisted **blocks** load through it. Two deliberate non-members, stated
so this paragraph is not itself an over-claim: `SendJournalBlock` has no
standalone loader (it only ever loads inside the bundle) so it shares the
comparison but needs no prefix gate; and `WalletLedger` — the bundle — keeps
its own pre-decode gate because it refuses with a different variant
(`UnsupportedFormatVersion`, not `UnsupportedBlockVersion`), which the shared
helper does not fit. The gate rests on a structural precondition —
each block declares its `u32` version first — which is itself pinned by a
table-driven test over all eight blocks, so a field reorder fails a test rather
than silently turning the gate into a comparison against an unrelated value.

Finishing-third: moving the gate orphaned two post-decode `check_version`
methods (`PScanState`, `PendingPostBlock`) — neither block is in the
`WalletLedger` bundle, so nothing fanned out to them, and re-checking a value
the pre-decode gate just refused on is vacuous. Both deleted, in keeping with
this PR's own thesis. The bundle blocks keep theirs: `check_all_block_versions`
is a real caller over already-decoded blocks.

### Kept, docstrings corrected (named future vehicle or ratified retention)

| Field(s) | Why kept |
|---|---|
| `creation_anchor_hash` (`SyncStateBlock`) | named staking-canonicity "trust floor" concept + pending newtype migration |
| `scanned_pool_txs` (`TxMetaBlock`) | provisioned for the Stage-4 `MempoolMonitorActor` — that actor is REJECTED (2026-12-07, `V3_WALLET_DECISION_LOG.md` "Mempool eviction ends no send"); the field stays because the tx-key retention check and invariant I-2 read it, though nothing writes it |
| `change_amount` / `SendRecipient.address` / `SendInputRef.amount` (`SendRecord`) | SJ-DQ-1 full row: replay cannot recover counterparty + the split; awaiting the OUTGOING detail projection |
| `accruals` (`PScanState`) | SP-7 `C_min` reader (`finalized_inflow`) is `#[allow(dead_code)] // transient`. The resume seam round-trips the map (`PScanAccrual::from_state` / `to_state`) — not a reader; see the correction below |
| `PFundingOutputRecord.epoch` | kept alongside `accruals` for SP-7 per-output attribution; likewise round-tripped through the rule-118 seam, with no reader |
| `RetiredPersonaRecord.{release,retired}_epoch` | ratified done-side authoritative-record provenance (2026-06-29 round); derive-forward keys on `p_slot` |
| `BookkeepingBlock.{primary_label, address_book}` | reserved future UX surfaces; the address book is an open per-feature question |

`SWSP _reserved` is **not** a finding — const-zero write with a non-zero
refusal gate is standard forward-compat framing.

### Correction (review round, 2026-08-12): `BondPostRecord.height` was never dead

The first pass filed `BondPostRecord.height` in the table above, claiming its
only consumer was the dormant 2d-2 SP-R0 reconcile GC. **That was wrong**, and
it is recorded here rather than quietly edited out, because the census is this
PR's deliverable and a census that can be silently corrected is not evidence.

`claim_orchestrator::last_confirmed_sweep_height` takes the max `height` over
the persona's posts and passes it to `BackingSet::from_spendable` as the
emission claim's legal-tranche boundary — a live production consumer on the
claim path, squarely inside the "behavior changes with the value" definition
above. Retaining the field on a *dormant-vehicle* rationale would have licensed
a later maintainer to drop the vehicle and then the field, silently moving the
claim's spendable backing window. The row is deleted from the kept table; the
field is simply live.

*(2026-12-19: that consumer is gone. A claim spends the persona's pair
(`MARKET_STAKE_ENTRY.md` SL-D13), so no post height bounds it. The field's
reader is the phantom GC's reconcile, whose `Present` verdict carries the
height.)*

**Method defect the correction exposes, and the fix applied to the rest of the
table.** The original pass grepped for the *word* reader instead of applying
the definition above. Several kept fields are touched on the rule-118
state⇄transform resume seam, which round-trips whole records — those hits are
**not** live readers by the definition, since nothing's behavior changes with
the value. So a reader-grep both over-reports (round-trip noise) and
under-reports (a genuine consumer hides in the noise), which is how a live
`BondPostRecord.height` consumer went unseen. Every remaining kept row was
re-verified against the definition rather than the grep, and its docstring now
names the round-trip explicitly — "no live reader; the resume seam
round-trips it, which is not a reader" — so the next person to grep does not
read the docstring as a lie. One vocabulary throughout: **live reader**, as
defined above.

### Wired (the tx_notes / PR-SJ-2 confirmation)

`tx_notes` (`TxMetaBlock`) was persisted-but-inert. Rather than delete it, it
was wired per its ratified SJ-DQ-7 disposition (`WALLET_SEND_RECORD.md`
§SJ-DQ-7 resolution): `Engine::set_tx_note` writer + `note`-on-`TransferView`
reader + `set_tx_note` / `get_tx_note` RPC + OpenAPI. Now live.

`get_tx_note` is part of the wiring, not an extra: `set_tx_note` accepts a note
on any txid the wallet is a party to (`WALLET_SEND_RECORD.md` §SJ-DQ-7, amended
2026-08-12 to a membership precondition), some of which — a still-pending or
pool-only tx — have no `TransferView` row yet, while `TransferView.note` can
only annotate rows that exist. Without the paired reader a note on a
not-yet-materialized txid would be write-only — acknowledged, persisted,
unreadable. It also gives `Engine::tx_note` its first caller, so the wiring has
no dead half.

The map's bound was made structural in the same pass: `TxMetaBlock::tx_notes`
is now **private**, with `set_note` the only door in, so `TX_NOTE_MAX_BYTES` is
an invariant rather than a convention a public field let any caller bypass.
Note *count* is deliberately not capped — the same position `scanned_pool_txs`
holds: a count policy belongs to the orchestrator that knows the wallet's
transaction population, no defensible derivation exists for a number that would
refuse a user's next annotation, and the outer ceiling (`PAYLOAD_BODY_MAX`, on
the write path) already bounds file growth.

**Inert-field findings, closed:** `attributes` **deleted**, `tx_notes`
**wired**, `AddressBookEntry.payment_id` **still pending** its own disposition
(it rides with the retained `address_book`, an open per-feature question).
