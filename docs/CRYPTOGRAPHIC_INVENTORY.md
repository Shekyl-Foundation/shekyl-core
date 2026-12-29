# Shekyl Cryptographic Bill of Materials (CBOM)

**Form:** markdown design-doc (rule-91 maintained). A CycloneDX JSON view can be
emitted later if a Phase-9 auditor asks; the authoritative content is here.

**Accretive, not a final sweep** (user directive, see
[`SIGNATURE_ALIGNMENT.md`](design/SIGNATURE_ALIGNMENT.md) §4). Each SA-round PR
files the section it already enumerated, so nothing is enumerated twice and this
document lands populated rather than being "discovered" at SA-6. SA-6 *closes and
formalizes* (audit-status column, infra PQ posture); it does not discover.

## Section status

| § | Content | Owed by | State |
|---|---|---|---|
| 1 | Primitive pins + RNG-source map | SA-1 (merged #426) | **FILED (SA-6, below)** — transcribed from [`SIGNATURE_ALIGNMENT.md`](design/SIGNATURE_ALIGNMENT.md) §1.5/§4, every pin re-verified at source 2026-08-14 |
| 2 | Signing-surface inventory (which key signs which surface) | SA-2 (merged #428) | **FILED (SA-6, below)** — transcribed from [`SIGNATURE_ALIGNMENT.md`](design/SIGNATURE_ALIGNMENT.md) §2.1, scheme-domain consts re-verified at source 2026-08-14 |
| 3 | **Domain / DST registry (by mechanism)** | SA-3b | **FILED (below)** |
| 4 | Known non-PQ surfaces (curve-based ZK risk register) | SA-6 | **FILED (below)** — §5 referenced this section before it existed; SA-6 wrote it |
| 5 | Persona no-classical-backstop row | SA-5 | **FILED (below)** — surveyed negative: no persona surface is ML-DSA-only |
| 6 | Close + formalize (audit-status, infra posture, release signing) | SA-6 | **CLOSED (below)** |

---

## § 1 — Primitives, pins, and the RNG-source map — FILED (SA-6, from SA-1)

Enumerated by SA-1 (PR #426, `SIGNATURE_ALIGNMENT.md` §1.5 + §4 seed list);
transcribed and **re-verified at source 2026-08-14** (crate manifests +
`shekyl-crypto-pq/src/rng.rs`); the FIPS crates' versions re-read against `rust/Cargo.lock`
2026-12-10. The workspace toolchain is pinned at **Rust 1.97.1** (`rust-toolchain.toml`; version pins
in the workspace `Cargo.toml` carry their own rationale comments).

The FIPS crates' releases are watched (`rust/UPSTREAM_WATCH.toml`, `[[dependency]]`). A release
after the one read fails
the weekly upstream watch until it is read and recorded here, and the lock may not hold a version
newer than the one read. Moving a pin re-runs that crate's registered timing and the branch gate
([`design/CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md), the standing checks). Read: fips203 and
fips205 0.5.0 (#1494, merged 2026-11-22); fips204 0.5.1 (2026-12-14), which carries the fixes the
retired Shekyl fork of 0.5.0 did (GHSA-76g4-mq38-7mcv, GHSA-qm6h-6xvj-x26r); fips204 0.5.2
(2026-12-22), which hides the sign masks on secret coefficients from the optimizer
(RUSTSEC-2026-0707, GHSA-p9j3-gfcv-m6fg). fn-dsa's record is
[`design/FN_DSA_HYBRID.md`](design/FN_DSA_HYBRID.md) §2.

| Primitive | Crate / pin | Role | Audit status |
|---|---|---|---|
| ML-KEM-768 | `fips203 =0.5.0` (**exact**) | Output encryption / address `ek` (hybrid KEM with X25519) | No external audit. Exact-pinned: the crate's internal `DummyRng { fill_bytes = unimplemented!() }` pattern makes silent minor-version drift a panic hazard (rationale at the pin) |
| ML-DSA-65 | `fips204 =0.5.2` (**exact**), the crates.io release, no `[patch]` | PQ half of `HybridEd25519MlDsa` (all four §2 surfaces); per-persona archival signing key; an account's, a multisig member's or a persona slot's ML-DSA-65 claim key (`PQ_OUTPUT_KEY_CUSTODY.md` §12.2, §12.4, §12.8), generated from `ξ` itself | No external audit. Same exact-pin rationale. **ACVP keyGen KATs vendored** for the claim key's path (`test_vectors/ML_DSA_65_ACVP/`, NIST ACVP-Server `a7f283cdc`) |
| SLH-DSA-192s | `fips205 =0.5.0` (**exact**) | Wallet message signing (SM round; the last Module-LWE/SIS-**uncorrelated** signature surface) and the ratified address-v2 48-byte pk field; an account's, a multisig member's or a persona slot's SLH-DSA claim key (`PQ_OUTPUT_KEY_CUSTODY.md` §12.2, §12.4, §12.8) | No external audit; **ACVP cross-check KATs vendored in our own `test_vectors/`** (NIST ACVP-Server `a7f283cdc`), which forecloses the unfixable nonconforming-keygen branch |
| FN-DSA-1024 | `fn-dsa =0.4.0` with `fn-dsa-comm`, `-kgen`, `-sign`, `-vrfy` (**exact**, all five) | PQ half of `HybridEd25519FnDsa` (hybrid scheme 3). Each archival persona derives a receipt key under it (`ArchivalPKeys::receipt_sign_pk`), which signs the serve receipt (`SCHEME_DOMAIN_RECEIPT`). A block's witness signs its bundle commitment with a fresh scheme-3 key per block (`SCHEME_DOMAIN_WITNESS_BUNDLE`) | No external audit. **Pre-standard**: FIPS 206 is not final, and a genesis-tagged build on a pre-1.0 crate is refused (`check_fn_dsa_genesis_gate.py`). Dependency record: [`design/FN_DSA_HYBRID.md`](design/FN_DSA_HYBRID.md) §2 |
| Ed25519 | `ed25519-dalek 2.2.0` / `curve25519-dalek` | Classical half of every hybrid signature; the **house Schnorr** (`crate::schnorr`, raw spend scalar — dalek `SigningKey` structurally cannot sign for it) for reserve proofs and the message-signing outer half | RustCrypto/dalek lineage (community-audited upstream); house Schnorr is ours, hedged-nonce |
| cSHAKE256 | `sha3 0.10` | Every domain-separated derivation/preimage (mechanism 1 of §3; 60 domains) | RustCrypto audited lineage |
| Keccak-256 | `sha3 0.10` (`shekyl_crypto_hash::keccak256`; single implementation, empty-input KAT pins byte-identity; C ABI export keeps the `shekyl_cn_fast_hash` name) | Consensus content identity (txid / block / leaf / fingerprint) — **identity, never separation** (`keccak=identity, cSHAKE=separation`) | Same |
| SHA-512, Blake2b512 | `sha2` / `blake2 0.10` | HKDF backbone (mech 2); Blake2b DSTs incl. `DOMAIN_PQC_LEAF` (mech 4) | Same |
| Bulletproof+ / FCMP++ curve stack | First-party (`shekyl-gbp`, `shekyl-gbp-circuit`, `shekyl-ec-gadgets`, `shekyl-ec-divisors`, `shekyl-fcmp-membership`, `shekyl-helioselene`); upstream changes listed by the upstream watch | Range proofs; membership + SAL | **The known non-PQ surface — see §4** |

**RNG-source map (the F-8 audit, PR-SA-1).** Verdict at audit:
**inconsistent-only** — no test-double RNG, dummy RNG, or deterministic seed
reachable from any production key/nonce/signing path; every generic
`<R: RngCore>` seam closed by an OsRng(-seeded) production wrapper. The
structural close is a deliberate **two-policy split**, owned by
`shekyl-crypto-pq::rng`:

- **Nonces / hedging — fail-safe:** `hedged_fresh32()` degrades to the
  deterministic hedge on entropy failure instead of panicking (bad RNG must
  never become nonce reuse; dead RNG must never become a crash loop). The
  DLEQ nonce (F-1, the one bare `Scalar::random` the audit found protecting a
  full spend scalar) now binds every challenge input through this seam.
- **Key material — fail-loud:** a key minted from a degraded source is the
  worse outcome, so this path does not use the hedge. Inside
  `shekyl-crypto-pq` the draw is the crate-private `key_material32`:
  32 fresh bytes, or an error, never zeros. Callers outside this crate
  still draw `OsRng` and handle the error at the site (`stake_engine`'s
  `try_fill_bytes` preflight).

Hybrid scheme 3 (2026-10-09) sits on both sides of that split and adds no
third policy. FN-DSA's signer takes a generic RNG and draws through
`fill_bytes`, which cannot report failure; it is handed `HedgedOsRng`, the
fail-safe policy as an adapter, and the crate itself mixes the signing key
and the message into every draw. A fresh scheme-3 key takes its seeds from
`key_material32`, which is fail-loud. The seeded entries that pin vectors
and benches are behind `test-utils`.

**Seeded key generation has one stream (2026-10-10; the cipher has lived on
the heap since 2026-10-11).** A key that must come back from the wallet seed
is generated from `seeded_rng::SeededRng`, a ChaCha20 stream over 32 seed
bytes: ML-DSA-65 per-output and persona keys, the ML-KEM-768 address key,
the FN-DSA-1024 receipt key. It is the stream
`rand_chacha::ChaCha20Rng::from_seed` gives, which those keys were frozen
on. The cipher lives on the heap: a move of the generator copies a pointer,
and drop wipes the cipher there. `ChaCha20Legacy::new` still returns the
cipher by value, so that one constructor temporary is not wiped
(`FN_DSA_HYBRID.md` `FND-14`). It is deterministic by construction and is
not an entropy source; the verdict above, that no deterministic seed is
reachable from a path that should draw fresh randomness, is unchanged,
because its only production callers are the three re-derivations. One
seeded ML-DSA-65 key does not use the stream: an account's claim key is
FIPS 204's key generation from its 32-byte `ξ` directly
(`claim_key.rs`), so any FIPS 204 implementation rebuilds it, and NIST's
ACVP cases hold that path.

F-1..F-8 dispositions all landed in PR-SA-1 (F-7's test-keygen gating rode
PR-SA-2 with the trait rewrite, as recorded); the per-finding table stays in
`SIGNATURE_ALIGNMENT.md` §1.5 — this section records the *standing policy*,
the alignment doc records how it was reached.

---

## § 2 — Signing-surface inventory — FILED (SA-6, from SA-2)

Enumerated by SA-2 (PR #428, `SIGNATURE_ALIGNMENT.md` §2.1); scheme-domain
constants **re-verified at source 2026-08-14** (`shekyl-crypto-pq/src/signature.rs`).
Every surface signs with `HybridEd25519MlDsa` — the **nested combiner**
(`HYBRID_SIG_VERSION = 2`: ML-DSA inner over the 64-byte cSHAKE preimage,
Ed25519 outer over `inner ‖ σ_pq`; a frozen v1 parallel-combiner fixture is
pinned to **reject**), `verify → Result<()>` fail-closed (the F1
`Ok(false)`-falls-through class is unrepresentable), and a required
scheme-level domain (`preimage = cshake256_64(domain, scheme_id ‖ msg)` — the
scheme id inside the signed preimage is SA-R-5's cross-scheme-confusion
close):

| # | Surface | Signs | Verifies | Scheme domain (verified const) |
|---|---|---|---|---|
| A | Tx per-input PQC auth (whole-payload hash) | bond / emission-prefix / spend paths | submit verifier + C++ `tx_pqc_verify` | `shekyl/pqc-auth-tx-v1` (multisig participants: `shekyl/pqc-auth-tx-multisig-v1` — same surface, distinct scheme) |
| B | Archival bond-post vin | **rides surface A** (SA-2b ruling: the whole-tx hash binds the vin type tag, cross-role replay structurally foreclosed; the parked dedicated preimage S1 was **deleted**) | as A | as A |
| C | Emission auth — claim | `stake_engine/claim.rs` | `emission_verify` claim leg | `shekyl/archival-emission-claim-scheme-v1` |
| D | Emission auth — backing | `stake_engine/claim.rs` (Auth-B) | `emission_verify` backing leg (the §5 surface-2 triple) | `shekyl/archival-emission-backing-scheme-v1` |

The pinned-positive KAT battery (`PQC_HYBRID_V2_KAT.json`: one verified
vector per surface, cross-surface rejection, domain-string tripwires) is the
executable form of this table; a surface added without a row fails the KAT
writers' cross-surface sweep, and the §3 registry gate pins the domain
literals themselves.

Two more surfaces sign with hybrid scheme 3, `HybridEd25519FnDsa`
(Ed25519 + FN-DSA-1024), not with the scheme above: the serve receipt
(`shekyl/archival-receipt-scheme-v1`, the persona's receipt key) and the
witness's signature over a block's bundle commitment
(`shekyl/archival-witness-bundle-scheme-v1`). Their record is
[`design/FN_DSA_HYBRID.md`](design/FN_DSA_HYBRID.md) and their vectors are
`FN_DSA_HYBRID_V1_KAT.json`.

---

## § 3 — Domain / DST registry (by mechanism) — FILED (SA-3b)

**Single source of truth:** [`design/CRYPTO_DOMAIN_REGISTRY.tsv`](design/CRYPTO_DOMAIN_REGISTRY.tsv).
Every production domain-separation byte-string in the Rust workspace, one row per
literal, grouped by the ONE keyed/hashing mechanism that consumes it. This section
**narrates**; the TSV is authoritative and machine-checked. Do not maintain a second
copy of the strings here — that would be the exact drift the SA through-line rule
(§5) forbids.

**Why by mechanism, not a flat list.** A domain-separation collision only matters
between two contexts that feed the *same* primitive. Every domain seam feeds exactly
one mechanism, so distinctness is an intra-mechanism property; a flat all-pairs test
would be a category error (and would spuriously flag the legitimate cross-mechanism
reuse of `b"nonce"`).

**Census (dated snapshot, 2026-12-05, counted from the TSV's production rows): 134 registered rows across the five mechanisms —
139 including the two micro-buckets.** The `shekyl/`-prefix lens saw ~28 at SA-3b — a severalfold undercount, which is the
measure of the blind spot SA-3b closes (SIGNATURE_ALIGNMENT §3.1). (The table below
sums to 139: the five mechanisms 134, plus the two micro-buckets, 1 + 4.) **This table is a
snapshot, not the checked copy** — the per-mechanism counts are pinned once, against
the parsed TSV rows, in `domain_registry.rs::PRODUCTION_PINS`; when the registry
legitimately changes, that pin fails and this table is refreshed with a new as-of
date. SA-3c moved `snapshot-id` from mechanism 5 to mechanism 1 (cn_fast_hash →
cSHAKE); the total was unchanged (one domain recategorized, not added). The
2026-08-15 refresh added one mechanism-2 info label,
`shekyl-archival-p-msg-sign-slh-dsa-192s-v1` (the persona's SLH-DSA-192s
key), which the 2026-10-18 refresh below removes. The
2026-10-10 refresh adds two more: `shekyl-archival-p-receipt-ed25519-v1` and
`shekyl-archival-p-receipt-fn-dsa-1024-v1`, the seeds of the persona's
receipt key (hybrid scheme 3), the eighth and ninth archival-P labels. The
2026-09-10 refresh adds three mechanism-1 customizations for digest v0:
`shekyl/chain-digest/v0`, `shekyl/chain-digest/v0/chain`,
`shekyl/chain-digest/v0/spent-elem`. The 2026-09-13 refresh **removes** one
mechanism-1 customization: `shekyl/archival-attestation-nonce-v1`, the v1
block-bound pass-countersignature nonce. `SF-D8` (`ARCHIVAL_SHARD_FETCH.md`)
replaced the derived nonce with a requester-random one carried on the record,
so the derivation — and its domain — has no call site. The signing-scheme
domain (also mechanism 1, `shekyl/archival-attestation-scheme-v1`) was
re-versioned to `-v2` in the same change; a rename, not a count change. The
2026-09-15 refresh adds one mechanism-1 customization:
`shekyl/chain-store/undo-log/post-image-v1`, the chain store's undo-entry
post-image digest (S-CHAIN-W, DRS-E1 increment 3) — and brings the table's
mechanism-1 count current with `PRODUCTION_PINS` (30), which the 2026-09-10
and 2026-09-13 refreshes had moved without editing the row below. The
2026-10-04 refresh adds one mechanism-1 customization,
`shekyl/archival-pass-delivery-digest-v1` (`SF-D8`'s delivery digest),
re-versions the attestation signing-scheme domain to `-v3` (a rename, not a
count change), and recounts every row of the table from the TSV, so each
equals its `PRODUCTION_PINS` entry (live + frozen). The 2026-10-08
refresh adds two mechanism-1 customizations for settlement:
`shekyl/archival-settlement-select-v1` (which three of a pair's issued
draws count) and `shekyl/archival-issued-index-v1` (one issued draw's term
in its epoch's digest), and one for the shard view,
`shekyl/archival-shard-view-hash-v1` (`SV-D1`'s view hash of a `W`-byte
shard, over its archival bytes). The 2026-10-09 refresh adds two more, the
scheme domains of hybrid scheme 3: `shekyl/archival-receipt-scheme-v1` and
`shekyl/archival-witness-carrier-scheme-v1`. The
2026-10-10 refresh adds four mechanism-1 customizations for Slice C's secret
draw: `shekyl/archival-draw-v1`, `shekyl/archival-draw-commit-v1`,
`shekyl/archival-challenge-nonce-v1`, and
`shekyl/archival-serve-credit-batch-v1` (`ARCHIVAL_SERVE_CREDIT_SPEC.md`
§4, §5.2, §7.3), and two for P's W-shard body store:
`shekyl/p-store-aead-v1` and `shekyl/p-store-slot-v1`. The open-time
key check is an AEAD cell under the derived key, not a third
customization. The same day's later edit removes
`shekyl/archival-challenge-assignment-v1`: the public urn is deleted,
and that label had no production caller. The RT-W8 refresh of the same date adds the
RPC channel's three: two mechanism-1 customizations,
`shekyl/rpc-rendezvous-name-v1` and `shekyl/rpc-static-fingerprint-v1`, and
one label in a new one-entry mechanism 7, `shekyl/rpc-channel-v1`, whose own
bytes are mixed into the channel's Noise handshake as its prologue. (That
label is `shekyl/rpc-channel-v2` since 2026-12-21, when the channel's
version changed with the node's progress record, `RPC_CHANNEL.md` `RT-O38`;
`-v1` is retired, and the count is unchanged.) The
2026-10-11 recount is that RT-W8 census plus the two mechanism-2 receipt
infos named above. The 2026-10-12 refresh adds four mechanism-1
customizations for the serve-credit bundle (`ARCHIVAL_SERVE_CREDIT_SPEC.md`
§6.2, §7.3): `shekyl/archival-witness-bundle-scheme-v1`, the scheme domain
of the witness's signature over the bundle commitment under hybrid scheme
3; `shekyl/archival-serve-credit-bundle-v1`, the bundle commitment the
witness signs; `shekyl/archival-bundle-prunable-v1`, the hash of a bundle's
prunable bytes that its reference carries; and
`shekyl/archival-bundle-root-v1`, the header root over a block's bundle
references.
`shekyl/archival-serve-credit-batch-v1` and
`shekyl/archival-witness-carrier-scheme-v1` stay registered beside them.
The 2026-10-17 refresh adds four more mechanism-1 customizations. Three
are the batch-verification weights of 2026-10-15 (ruling R3), which moved
the pin without refreshing this table: `shekyl/bp-plus-batch-weights-v1`
for Bulletproofs+ (CEN-H19), and `shekyl/fcmp-pp-batch-weights-v1` and
`shekyl/fcmp-membership-only-batch-weights-v1` for the two FCMP++
verifies. The fourth is `shekyl/archival-drawable-epoch-v1`, the digest of
an epoch's drawable set that the settlement writer writes at the epoch's
open and checks at its settlement (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §9.5
check 2; `SO-D12` increment 2). It is a local store check, never read by a
consensus rule. The 2026-11-01 refresh replaces it with
`shekyl/archival-drawable-epoch-v2`, one function and one site: the
digest now also covers the archive width and the support stream's
members with their receipt keys (`SO-D12q`), so the encoding changed and
the version moved with it (rule 30). The 2026-11-04/05 refresh is the
signing envelope (`NETWORK_IDENTITY.md` §2.4.1, NI-R17): every
network-bound mechanism-1 domain is framed through one function, and the
rows are `shekyl/network-name-v1`, `shekyl/tx-signable-v1`,
`shekyl/fcmp-spend-signing-v2` (the hash every hybrid spend signature is
over, 64 bytes), `shekyl/msg-sign-v2` (`shekyl/msg-hash-v1` retired), the
four proof frames `shekyl/tx-proof-{outbound,inbound}-v1`,
`shekyl/reserve-proof-message-v1` and `shekyl/reserve-proof-dleq-context-v1`,
`shekyl/multisig-address-v3`,
`shekyl/archival-emission-auth-{backing,claim}-v4` and
`shekyl/archival-serve-credit-bundle-v2` (the bundle commitment, now
64 bytes under the network's id; `-v1` goes). No row is kept retired
before genesis (Rick, 2026-11-05): `shekyl/archival-serve-credit-batch-v1`,
`shekyl/archival-witness-carrier-scheme-v1` and the test-only
`shekyl/archival-serve-challenge-leaf-v1` are deleted with their code.

The 2026-10-18 refresh removes one mechanism-2 info label,
`shekyl-archival-p-msg-sign-slh-dsa-192s-v1`: a persona has no address, so
nothing needs its SLH-DSA key and the bundle no longer derives it
(`FN_DSA_HYBRID.md` `FND-25`). The same refresh recounts every row from the
TSV.

The 2026-11-04 refresh adds one mechanism-1 row, `shekyl/network-name-v1`
(`name_id`, the network name's 16-byte binding), and moves the mechanism-2
salt label from `shekyl-master-derive-v2-` to `shekyl-master-derive-v3`, the
salt being `name_id ‖ purpose` (`NETWORK_IDENTITY.md`; the signing envelope
§2.6, Rick's ruling of 2026-11-04).

The 2026-11-12 refresh (the SO-D12 4b switch, PR #1327) removes six
mechanism-1 rows. Four go with the serve-credit input:
`shekyl/archival-serve-challenge-leaf-v2`,
`shekyl/archival-serve-challenge-fire-v1`,
`shekyl/archival-serve-credit-response-v1` and
`shekyl/archival-serve-credit-scheme-v1`. Two go with the identity-key pass
path and the attestation record: `shekyl/archival-attestation-scheme-v3`
and `shekyl/archival-attestation-root-v1`. Serve credit comes only from
admitted bundles: the receipt key signs every serve receipt, and
`validate` runs the bundle verifier, the one reader of the four bundle
labels. The same refresh recounts every row from the TSV, mechanism 2
included (7 salts + 35 infos).

The 2026-11-15 refresh (multisig E′ slice 4a-1, R-14) adds four
mechanism-2 info labels, each an HKDF-SHA-512 expand of a spend intent's
`kem_randomness_seed`: `shekyl/multisig-intent-tx-seed-v1` (the
transaction's seed, 32 bytes), `shekyl/multisig-intent-pseudo-out-blind-v1` (each
input's pseudo-out blind but the last, which balances the outputs' masks),
`shekyl/multisig-intent-rerandomize-v1` (each input's FCMP++
rerandomization seed) and `shekyl/multisig-intent-seed-fingerprint-v1`
(the seed's one-way replay fingerprint, which a member's replay set holds
in place of the seed). Every member of a group derives them alike, so the
group builds one transaction without exchanging its randomness
(`PQC_MULTISIG.md` §9.5). The vectors
(`docs/test_vectors/MULTISIG_INTENT_DERIVE_V1.json`) are written and
checked by an independent stdlib oracle
(`scripts/kat/multisig_intent_derive_oracle.py`).

The 2026-11-17 refresh (multisig E′ slice 4a-1, R-24) adds one
mechanism-2 info prefix, `shekyl/tx-output-order-v2`: the stream a transaction's seed expands, with no salt, for the Fisher–Yates shuffle that
orders every wallet-built transaction's outputs
(`shekyl-crypto-pq` `output_order.rs`, `TxKey::output_order`). Its vectors
(`docs/test_vectors/TX_OUTPUT_ORDER_V2.json`) are written and checked by an
independent stdlib oracle (`scripts/kat/tx_output_order_oracle.py`). The
same refresh recounts every mechanism from the pins, mechanism 1
included (56).

The 2026-11-19 refresh (`WSS-Q16`, the persona body-store fill) adds one
mechanism-1 customization, `shekyl/shard-rows-digest-v1`: one step of a
shard's rows digest, the chain over each in-domain transaction's retained
rows that the persona scan seals per shard and a body store recomputes from
a frame (`shekyl-wire` `shard_frame.rs`, `rows_digest_step`). It is a local
store check, never read by consensus. Its step is pinned by two vectors
computed with a pure-Python cSHAKE256 checked against NIST SP 800-185
sample 3, not regenerated from this crate's output.

The 2026-11-21 refresh (`CF-4b`, trace version 2) adds one mechanism-1
customization, `shekyl/chain-store/tables-digest/v1`: one 32-byte
commitment to every table a chain store holds, row for row, that a replay
trace carries at each indexed event of a forged chain and a replay holds
the store to (`shekyl-chain-store` `tables_digest.rs`, `tables_digest_v1`).
It is a comparison against a trace, never read by consensus. Its known
answer is computed by `scripts/kat/stdlib_cshake.py`, not regenerated from
the crate's output. Mechanism 1 is 58.

The 2026-11-21 refresh removes one mechanism-2 info, `shekyl-prefs-hmac-v1`:
the wallet prefs file and its HMAC key are deleted (Rick, 2026-11-21;
`V3_WALLET_DECISION_LOG.md`), and the row goes with its code, as a label
with no production caller does before genesis (the registry's retired
section, 2026-11-05). Mechanism 2 is 46, and the five mechanisms total
130 (135 with the two micro-buckets).

The 2026-12-04 and 2026-12-05 refreshes (serai's crypto crates first-party, #1631) add four
frozen-inherited mechanism-3 labels: `shekyl-frost`'s `FROST`, `nonce` and
`commitments`, which separate parts of the algorithm transcript the SAL
multisig signs under, and `FROST_rho`, the root of the transcript its binding
factors come from (`FROZEN_DOMAIN_SEPARATORS.md`). They were in the graph
before as the published `modular-frost`; they are rowed now because the crate
is workspace code. `shekyl-schnorr`'s half-aggregation, which no Shekyl crate
called, is deleted with its label (`signatures`), and `shekyl-transcript`'s
test suite adds three test-only rows. Mechanism 3 is 8,
and the five mechanisms total 134 (139 with the two micro-buckets).

The 2026-12-18 refresh (armored proofs, Rick, 2026-12-18) adds two
mechanism-1 customizations, `shekyl/tx-proof-ck-v1` and
`shekyl/reserve-proof-ck-v1`: the 4-byte checksum of a tx proof's and a
reserve proof's armored string (`shekyl-engine-core` `proofs_caps.rs`,
computed by `shekyl-encoding`'s `armor.rs`, the codec message signatures
use under `shekyl/msg-sig-ck-v1`). Like that one, each is a typing check,
not a security one: the proof inside is verified. Each kind has its own
domain so a proof of one kind never checks as the other. Mechanism 1 is
60, and the five mechanisms total 136 (141 with the two micro-buckets).

The 2026-12-23 refresh (the staking service's exit and control
derivations, `STAKING_SERVICE.md` STS-Q12, STS-Q16 and STS-F19) adds six
mechanism-2 infos and one mechanism-1 customization. The infos are per-slot
labels beside the persona's, under the same salt and info form:
`shekyl-archival-p-exit-ed25519-spend-v1`,
`shekyl-archival-p-exit-ed25519-view-v1` and
`shekyl-archival-p-exit-ml-kem-768-v1`, a slot's exit keys;
`shekyl-archival-p-control-ed25519-v1` and
`shekyl-archival-p-control-ml-dsa-65-v1`, its control key; and
`shekyl-archival-p-release-tx-seed-v1`, the seed of its release
transaction. The customization is `shekyl/release-exit-outputs-v1`, the hash a bond
post registers for its release's two outputs. Mechanism 1 is 61, mechanism
2 is 52, and the five mechanisms total 143 (148 with the two micro-buckets).

The 2026-12-23 refresh (the transaction seed) adds two mechanism-2 info
labels and changes what three others expand from. A transaction draws a
32-byte seed, and one HKDF-SHA-512 instance over it, with no salt, gives
the scalar `r` under `shekyl/tx-seed-key-v1` (64 bytes, reduced mod ℓ) and
the KEM root under `shekyl/tx-seed-kem-root-v1` (32 bytes), the IKM of
every output's KEM seed (`shekyl-output-kem-v1`); the output order's
stream expands from the same instance (`shekyl-crypto-pq` `tx_key.rs`).
Before this the KEM seed's IKM was `r` itself. `R = r·G` is on the chain,
so an adversary able to take a discrete logarithm, knowing a recipient's
address, could rebuild the X25519 ephemeral secret and the ML-KEM
encapsulation seed of every output paid to it, and with them the shared
secret and the per-output key: the hybrid KEM gave such an address no
post-quantum protection. Now `r` is an input of nothing. A discrete
logarithm still reads `r`, and the X25519 ephemeral secret from the
ephemeral public key, and neither gives the ML-KEM encapsulation seed or
the KEM root (HMAC-SHA-512 as a PRF). The wallet stores the seed, and an
outbound payment proof discloses it under `-v2` domains
(`shekyl-outbound-tx-proof-v2`, mechanism 5, and
`shekyl/tx-proof-outbound-v2`, mechanism 1), its verifier checking the
seed's scalar against the transaction's `R`. The genesis seed's frame is
`shekyl/genesis-tx-seed-v1` (was `genesis-txkey-v3`). The vectors
(`docs/test_vectors/TX_SEED_V1.json`) are written and checked by an
independent stdlib oracle (`scripts/kat/tx_seed_oracle.py`). A persona's
release goes through the same split: its slot's label,
`shekyl-archival-p-release-tx-seed-v1`, gives a 32-byte transaction seed.
Mechanism 1 is 61, mechanism 2 is 7 salts and 47 infos, and the
five mechanisms total 145 (150 with the two micro-buckets).

The 2026-12-25 refresh (#2061, Rick, 2026-12-25) replaces one mechanism-1
customization: `shekyl/chain-store/tables-digest/v2` takes the place of
`-v1`, which goes with its code, as a label with no production caller does
before genesis. The tables digest now commits to the rows a store holds
and not to its layout: a table with no rows adds nothing, and the
`schema_version` property is left out (`shekyl-chain-store`
`tables_digest.rs`, `tables_digest_v2`), so a replay trace (version `0x03`)
moves only when stored rows change. It is a comparison against a trace,
never read by consensus. Its known answer is computed by
`scripts/kat/stdlib_cshake.py`, not regenerated from the crate's output.
The counts do not move.

The output key custody build (`OKC-Q1`, `PQ_OUTPUT_KEY_CUSTODY.md`
§12.2–§12.4; slices 1, 5 and 6a) adds two mechanism-1 customizations and
six mechanism-2 infos. The customizations are the anchors' frames,
`shekyl/claim-anchor-v1` (an account's, and each persona slot's two) and
`shekyl/multisig-claim-anchor-v1` (a group's), each framed under the
network's name. The infos are an account's two claim keys,
`shekyl/claim-key-ml-dsa-65-v1` and `shekyl/claim-key-slh-dsa-v1`, and a
persona slot's four, `shekyl-archival-p-claim-ml-dsa-65-v1`,
`-claim-slh-dsa-v1`, `-exit-claim-ml-dsa-65-v1` and
`-exit-claim-slh-dsa-v1`, the SLH-DSA ones expanding to 72 bytes. A
multisig member's claim keys take the account's two infos over its own
32-byte seed, so they add no string. Mechanism 1 is 63, mechanism 2 is 7
salts and 53 infos, and the five mechanisms total 153 (158 with the two
micro-buckets).

The 2026-12-29 refresh (`SaltForKey`, Rick, 2026-12-29) deletes one
mechanism-5 prefix, `shekyl-subaddr-v1\0`, with its code: the output spend
offset had no production caller, and before genesis such a label goes
with its code. Mechanism 5 is 13, and the five mechanisms total 152 (157
with the two micro-buckets). The same change types the input of two rows,
`shekyl/multisig-blob-key-v1` and `shekyl-mlkem-chacha-seed`, as a key
derived under `salt_for` (`account::SaltForKey`), and deletes the harness
wallet's fixture derivation, whose salt and three infos were test-only
rows.

The serving socket's cutover (`SH-7`, `SERVE_TARGET_SOCKET.md` §4.4) adds
one mechanism-1 customization, `shekyl/serve-socket-name-v1`: the first
12 bytes of the persona's onion key framed under the network's name (a
`NameDomain`, `NI-R15`) name the persona's serving socket
(`shekyl-p-serve`, `ServeSocketName::derive`). It is a file name on the persona's own
computer, never sent and never read as evidence of anything. Mechanism 1
is 64, and the five mechanisms total 153 (158 with the two
micro-buckets).

| Mechanism | Entry point | Count | Frozen-inherited |
|---|---|---|---|
| 1 — cSHAKE256 customization | `cshake256_*`, `CShake256Core::new` | 64 | 0 |
| 2 — HKDF salt + info | `Hkdf::new(Some(salt))`, `.expand(info)` | 7 salts + 53 infos | 0 |
| 3 — FROST transcript label | `RecommendedTranscript::new`, `.domain_separate`, `Curve::CONTEXT/ID` | 8 | 7 |
| 4 — Blake2b DST | first `Blake2b512::update`; `sal_dst` tags | 8 | 0 |
| 5 — keccak / schnorr challenge DST | schnorr domain; `keccak256(..)` hash-to-point/scalar prefix | 13 | 8 |
| 6 — SHA3-256 direct-prefix (micro-bucket) | prefix fed straight to `Sha3_256` | 1 | 0 |
| 7 — Noise prologue label (micro-bucket) | a label's own bytes mixed into a Noise handshake hash as prologue | 4 | 0 |

Distinctness identity is per-mechanism; mechanism 2 is keyed by `(salt, info)`, since
one info under two salts is two derivations, not a collision.

**Frozen vs. live.** 15 of the 153 are **frozen-inherited** (mech-3: the FROST
ciphersuite id/context, the SAL-multisig transcript root and four of `shekyl-frost`'s own labels; mech-5: the FCMP++
generator and Bulletproof(+) DSTs). Frozen strings are byte-identical to the
un-vendored upstream, are pinned by derived-output KATs, and are **rule-93
carve-outs** (a rebrand sweep skips them) — enumerated with per-seam consequences in
[`FROZEN_DOMAIN_SEPARATORS.md`](FROZEN_DOMAIN_SEPARATORS.md), and the CI gate
cross-checks that every frozen row still has its entry there. The remaining 124 are
Shekyl-authored **live** strings: still byte-load-bearing, but ours to version (mint
a `…-v2` alongside a migration, never edit `…-v1` in place — SIGNATURE_ALIGNMENT §5).

**Test-domain segregation.** Domains minted by test/bench code are rowed
`test-only` and machine-checked to be disjoint from the production identities of
their mechanism (`test_domains_are_segregated_from_production`) — a test-only
domain equal to a live one would let a test-minted artifact verify against the
production context. Test-vs-test collisions are not policed. Completeness of the
test census has the same review-duty scope as mech 2/4/5/6 completeness below.

**Boundary (named, not silent).** The registry excludes, each with a rowed reason:
the RandomX Argon salt, Tor SAFECOOKIE HMAC keys, the `.onion` checksum prefix, and
file/wire magics (`SWSP`, `SHEKYLWT/WS`, `SSP1`, EPEE portable-storage header) —
none are cryptographic domain separation for our purposes. Transcript field
sub-labels, schnorr nonce/challenge sub-labels, and HKDF composed-salt
sub-components are out of scope (they never stand alone as a top-level context). A
silent omission is the failure mode a registry exists to kill, so both the
exclusions and the sub-label rule are stated in the TSV header.

**How it stays honest (no published constant).**

- **Distinctness test** — `rust/shekyl-crypto-pq/tests/domain_registry.rs`: reads the
  TSV, asserts intra-mechanism distinctness (the collision-catcher), rejects malformed
  mech ids / statuses / rows, pins the per-mechanism census counts (so a silently
  vanished row fails loudly), enforces test-domain segregation, and checks the mech-2
  salt-separated model still matches code. Runs on TSV-only changes too — the Rust
  workflow's path filter re-includes the registry.
- **CI gate** — `scripts/ci/domain_registry_gate.sh`: for every *registered* row,
  row-presence (`rg -F` the literal at its file, over comment-stripped code — a doc
  comment quoting the bytes cannot keep a row green) plus, when the const column is a
  real identifier, an exact `const <name>:` binding; entry-point count-pins (likewise
  comment-stripped) for mechanisms whose entry point always carries a domain (cSHAKE;
  FROST free-form transcript labels; FROST ciphersuite ID/CONTEXT in
  `shekyl-fcmp-proofs`); and a frozen-doc cross-check (every frozen-inherited row has
  its entry in `FROZEN_DOMAIN_SEPARATORS.md`). Anchored on the mechanism call site /
  registered literal, never the `shekyl/` prefix.
- **Binding gate** — `rust/shekyl-crypto-pq/tests/domain_binding.rs`: every production
  row's `binding`, `width` and `role` columns (`NETWORK_IDENTITY.md` §2.4.1), held to
  the code by parsing it: `id`/`name` cSHAKE rows are `IdDomain`/`NameDomain` constants
  of that kind and width, HKDF `name` rows sit beside `salt_for`, both Noise prologues
  come from a `&NetworkId`, `input:<type>` sites take the type, `local` is refused on
  authenticity evidence, `derived:` names a census rule, `enclosed-by` stays off
  Shekyl-owned rows, signed content is 64 bytes, and no retired label is reused. Rows
  it cannot hold yet are in `docs/design/DOMAIN_BINDING_RATCHET.tsv`, which only
  shrinks and must be empty at v3.1.0.

**Honest scope — completeness for mech 2/4/5/6 is a review duty.** The gate catches
drift and deletion of *registered* domains, and additions on always-domain entry
points (mech 1, mech 3). It does **not** automatically detect a new HKDF / Blake2b /
keccak / SHA3-256 domain string that lands without a registry row — those entry points
are general-purpose primitives used for non-domain hashing too, so a call-site count is
noise. When a PR introduces a new domain-like string into one of those mechanisms, the
reviewer checks that a row is added (and the distinctness test still passes). Do not
paper over this with a half-broken inverse scanner; false confidence is worse than an
honest boundary (rule 15/16).

Neither artifact makes any domain constant `pub`: the census aggregates the *bytes*
at test/gate time (visibility stays a real boundary), it does not import the consts.

---

## § 4 — Known non-PQ surfaces: the curve-based ZK risk register — FILED (SA-6)

§5 has cited this section since it was written; SA-6 makes the reference
true. This is the **recorded, accepted** quantum exposure — the one the
mission hierarchy's "hybrid PQC from genesis" deliberately does *not* cover,
because no production-ready lattice ZK stack existed to cover it with:

| Surface | Construction | What a CRQC gets | What it does NOT get |
|---|---|---|---|
| Range proofs | Bulletproof+ (Pedersen commitments, discrete log) | **Binding/soundness**: forge a proof over an unbalanced commitment — inflation risk. An *online* attack against the live chain | **Hiding**: Pedersen commitments are perfectly hiding — recorded amounts stay private *retroactively*, even against a future CRQC |
| Membership + spend-auth linkage | FCMP++ (curve trees + SAL, discrete log) | **Soundness** (online): forge membership for a leaf not in the tree. **Retroactive linkability is the harvest-now axis**: any recorded artifact whose *unlinkability* rests on computational DL hardness (the SAL linking-tag layer) is exposed to a future CRQC replaying the chain — unlike amounts, this is not information-theoretically protected | Theft on the proof alone — the per-input **hybrid PQC auth (§2 surface A) co-signs every spend**, so spend forgery additionally requires breaking ML-DSA-65. And the *view/scanning* layer does not fall with DL: per-output key derivation is hybrid-KEM (X25519 ‖ ML-KEM-768) from genesis, and the encapsulation's randomness is no function of anything a discrete logarithm reveals (the transaction seed, below) |

Posture, stated precisely — two different "V4"s must not be conflated:

- **Signatures:** hybrid from genesis; the V4 **lattice-only** step (the
  mission's third evaluation horizon) retires the *classical halves* of the
  hybrid signatures. It is a signature-layer transition.
- **The ZK/anonymity layer:** FCMP++ is the chosen primitive **from genesis
  by decision, with no planned lattice replacement** — the V4-A..D
  "lattice-based ring signature survey" is **retired**
  (`POST_QUANTUM_CRYPTOGRAPHY.md` §V4 Roadmap). This register is therefore
  the standing record of an *accepted* exposure, not a bridge to a
  scheduled fix: proof soundness (inflation/forgery) is an online-CRQC
  risk mitigated by the hybrid co-signature on spends, and the
  retroactive-linkability axis above is the recorded residual the
  hybrid-KEM view layer and perfectly-hiding amounts deliberately narrow
  but do not close.

**Reopen (rule 21):** two triggers, either suffices — (a) a
production-credible post-quantum membership/range proof stack becomes
available (re-opens the retired survey with a concrete candidate; the
decision is the upgrade lane's, this inventory only records it); (b) a
CRQC-credibility reassessment moves the harvest-now horizon inside the
chain's expected privacy lifetime, which would make the retroactive
linkability row above the binding constraint rather than a residual.

**The per-output key is not the recipient's alone (found 2026-12-23;
[`PQ_OUTPUT_KEY_CUSTODY.md`](design/PQ_OUTPUT_KEY_CUSTODY.md); `OKC-Q1`
ruled 2026-12-23 for a recipient-held anchor in the record, not yet
built).** Each output's hybrid signing key (`ml_dsa_seed` and
`ed25519_pqc_seed`) and the blinds of its `0x07` entry are HKDF outputs
of the KEM shared secret `combined_ss` and of nothing else. Whoever
holds `combined_ss` holds the key: the recipient, the output's creator,
anyone shown an outbound proof of the transaction, every holder of a
multisig intent, everyone for a genesis output, a holder of the view
secrets, and the builder of a block template, which draws the coinbase's
transaction key and so holds the shared secrets of the miners it pays
(`OKC-F2`). Two consequences:

- **The hybrid co-signature guards a spend against a forger who holds
  no shared secret.** It does not tell the recipient from the creator.
  In v3 the spend key does that, through the FCMP++ proof. A rule that
  lets the per-output key decide by itself, the `PL-D5` claim or a
  lattice-only spend, gives every holder of `combined_ss` the output
  (`OKC-F4`).
- **The transaction key does not bound the hybrid KEM (`OKC-F5`,
  closed by `OKC-Q2`).** A transaction draws a 32-byte seed. The scalar
  `r` and the KEM root are separately labelled HKDF outputs of it
  (§3, the transaction seed), and the ML-KEM encapsulation's seed is
  derived from the KEM root. `R = r·G` is on chain, so an adversary who
  breaks discrete log reads `r`, and `r` yields neither the seed nor the
  KEM root. Knowing a recipient's address as well, it still cannot
  rebuild `combined_ss` without breaking ML-KEM-768. Had the
  encapsulation taken `r`, the hybrid would have added no post-quantum
  protection for an address that is public; the KEM derivation vectors
  pin that the two differ.

---

## § 5 — Persona PQ posture: the no-classical-backstop survey (SA-5)

The archival staking persona `P` is the **first account-level ML-DSA** in the
system: principal account keys carry Ed25519 + ML-KEM only (per-output ML-DSA
lives on the output path), while `P` adds a stable per-persona ML-DSA-65 signing
key via deterministic seeded keygen (`ARCHIVAL_FIREWALL_GATE6.md` §9.6;
derivation in `shekyl-crypto-pq` `archival_p` = `ARCHIVAL_P_DERIVE_V1`). SA-5
owes this section an answer to one question: **is there a persona-authorized
surface that rests on ML-DSA alone?**

**Verdict: no. Every persona-authorized surface carries a classical backstop.**
The row is filed as a surveyed negative, with the per-surface evidence below.
Recording an exposure that does not exist would be the worse failure — it
mis-aims a rule-21 reopen and invites a later editor to "resolve the
inconsistency" by deleting the classical half that is actually there.

**Surface 1 — the persona's own signing keys: hybrid.** `P`'s identity key
`hybrid_sign_pk` (the on-wire `P_pubkey` / bond id) and its debit key
`bond_spend_pk` are both `HybridEd25519MlDsa` (Ed25519 + ML-DSA-65), like every
other hybrid in the tree. So the **bond-post `pqc_auths`** and the **bond-spend
authorization** carry a classical backstop: forging either still requires
breaking Ed25519 *and* ML-DSA. The V4 lattice-only transition retires the
classical half uniformly across `archival_p` and the principal account, and a
`bond_spend_pk` re-key path already exists (a Release, then a JoinMarket by a
new persona at the next slot; a persona id joins once) —
`ARCHIVAL_BOND_CONSTRUCTION.md` §12.

**Surface 2 — the reward-emission backing input (GF-1): hybrid, and the leaf
binds both halves.** This is the surface that *looks* single-primitive and is
not; the check is worth writing down because the membership-only framing invites
the wrong reading. Authorizing a persona's staked collateral as a backing input
takes **three** things, and consensus requires all of them (the
`emission_vin_verify` witness triple — `ClaimsVerified`, `BackingVerified`,
`AuthVerified` — is unforgeable without each minter running):

1. an **FCMP++ membership-only proof** — genuinely **no key image**; anti-replay
   on this surface is the per-epoch dedup layer, not a linking tag
   (`emission_vin_verify_backing`, `FCMP_MEMBERSHIP_ONLY.md` §7);
2. the **leaf binding** — the proof in (1) takes `backing_pubkey`'s key point
   `K = H_ℓ(backing_pubkey)·G_k` as its public value and opens the proven
   leaf's commitment `CM = K + r·J` to it in-circuit (`PL-D3`, 2026-09-14;
   replacing the C-1 hash gate of #277, whose `pqc_pk_hash` field left the vin);
3. **Auth-B — a hybrid Ed25519 + ML-DSA-65 signature** under that same
   `backing_pubkey` over the role-separated Q1 binding message
   (`emission_vin_verify_auth` → `verify_hybrid_auth` →
   `HybridEd25519MlDsa.verify`, domain `SCHEME_DOMAIN_EMISSION_BACKING`; signed
   wallet-side by `stake_engine/claim.rs`, which asserts the signer key equals
   the vin's `backing_pubkey`).

Step 3 is the classical backstop, and step 2 does not weaken it:
`pqc_key_scalar` is a cSHAKE256 read (`shekyl/pqc-leaf-key-v1`) over the
**full canonical `HybridPublicKey`** (Ed25519 ‖ ML-DSA — see
`derive_pqc_public_key`), so the committed leaf commits *both* halves. There is
no point on this path where ML-DSA is the sole authority. The module's own
docstring states the same posture: *"Both signatures are hybrid (Ed25519 **and**
ML-DSA-65) per the ratified R1.A posture — Auth-P has no membership-proof
classical fallback, so an ML-DSA-only auth would be a single point of
cryptographic failure."*

**Reopen — rule 21: none owed on the ML-DSA-alone axis.** No persona surface is
single-primitive, so there is no trigger to key to ML-DSA-65 cryptanalysis
specifically; an ML-DSA weakening degrades the persona surfaces to their
Ed25519 half exactly as it does every other hybrid in the tree, and the uniform
V4 re-key is the existing answer. The standing PQ risk on this path remains the
one already recorded in §4 — curve-based FCMP++/Bulletproof+ ZK soundness — which
is a *quantum threat to the proof system*, a different axis from signature
backstop and not re-litigated here. If a future surface authorizes a persona
action with an ML-DSA-only signature (no Ed25519 co-signature and no
hybrid-committed leaf), **that** is the reopen: it must be recorded here before
it ships.

(Note: `ARCHIVAL_FIREWALL_GATE6.md` §7.1/§9.8 carried stale "not-yet-landed"
prose for the C-1 leaf check alongside its own "discharged (#277)"
reconciliation notes; **SA-6 corrected all four sites** — the code at
`emission_verify.rs` was always the ground truth, and the doc now agrees
with it.)

---

## § 6 — Close: audit status and infrastructure PQ posture (SA-6)

**This inventory is closed as of 2026-08-14** — every section owed by the SA
round is filed, each against a dated at-source verification. The accretion
duty continues (a new primitive, surface, or domain lands with its row in the
same PR — §3's "review duty" scope applies file-wide); what ends here is the
*backlog*.

### Audit status (the honest column)

| Artifact | Status |
|---|---|
| FIPS crates (`fips203/204/205`) | Exact-pinned; **no external audit**; ACVP conformance vendored for SLH-DSA-192s (§1) |
| In-house constructions (nested combiner, house Schnorr, hedged RNG seam, domain registry) | Internally verified: pinned-positive KATs, frozen negative fixtures, CI gates (§1–§3); **no external audit** |
| External audit | **Owed at Phase 9** (`RELEASE_CHECKLIST.md`: 4-scalar leaf circuit audit + security/code audits, gated after the stressnet run). This document is the auditor's index; a CycloneDX JSON view can be emitted from it if the engagement wants one |

### Infrastructure PQ posture (surveyed 2026-08-14)

| Surface | Today | PQ posture |
|---|---|---|
| Release tags | Signed annotated tags per `docs/SIGNING.md` (canonical policy): GPG, Shekyl Foundation institutional key — certification-only primary held offline (`sec#` stub check written in as a verifiable invariant), hardware-token signing subkey (physical possession + PIN), personal-key fallback documented | Classical, and **ruled** — scheme, key, and ceremony are settled; the primary/subkey split means a lost token never compromises the identity |
| Release assets | Gitian deterministic multi-OS builds on tags (`.github/workflows/gitian.yml`); `--detach-sign` produces builder assert files, and the release job packages and publishes assets — **no per-asset signature step exists in the workflow, and tag-signing does not close this**: a signed tag authenticates the source point, not the binary a user downloads | **Wiring landed as tooling** (`scripts/release/sign_release_assets.py`, the scripted ceremony — SIGNING.md §Release assets); the checklist row closes when exercised on a real release. See below |
| Bundled Tor (expert bundle) | Upstream GPG fingerprint pin (`TOR_SIGNING_KEY_FPR`) + byte-pin re-verification chain (`tor-pin-verify` workflow, `RELEASE_CHECKLIST.md` rows) | Classical, upstream-controlled; the durable pin is the key fingerprint, and the in-tree byte pin bounds a compromised download to a loud test failure |
| Commit signing | House discipline: GPG-signed commits, verified before push | Classical; process-level, not CI-enforced — recorded as-is |

**Asset-manifest signing is owed before the first non-RC release tag —
a wiring task with a named owner, not an open decision (corrected
2026-08-15).** The SA-6 close filed this as a three-way scheme choice;
that overstated it — `docs/SIGNING.md` already rules the policy (GPG,
Foundation institutional key, offline-primary / hardware-subkey ceremony),
and the ruling extends naturally to assets with no new decision: the
release job gains a **signed `SHA256SUMS` manifest** step — the Foundation
signing subkey signs one manifest of asset hashes; users verify the
manifest signature, then check hashes. One signature covers every asset,
uses the same key and the same hardware-token ceremony as the tags, and
composes with the reproducible-build story (independent builders reproduce
the hashes; the Foundation signs the manifest of them). What tag-signing
alone cannot provide — authentication of the downloaded binary rather than
the source point — is exactly what this step adds. Trigger unchanged:
cutting the first non-RC release tag with the `RELEASE_CHECKLIST.md` row
unchecked is the failure. (The in-tree SLH-DSA-192s stack remains
*implementable* for a future PQ or hybrid manifest signature, recorded as
capability, not as an open question.)
