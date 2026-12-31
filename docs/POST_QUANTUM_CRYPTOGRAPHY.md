# Post Quantum Cryptography (PQC)

> **Last updated:** 2026-12-30
>
> **Status:** LIVING CONTRACT (spend-path hybrid). Address v2 / SLH-DSA-192s
> message-signing field: [`design/WALLET_MESSAGE_SIGNING.md`](design/WALLET_MESSAGE_SIGNING.md)
> SM-R-8 (signed 2026-08-13). Layout provisional under [CMV-Q4](design/CURVE_MARGIN_ROUND.md) from 2026-12-30. The SLH-DSA-192s choice stands. This doc remains SoT for spend/ownership
> Ed25519 + ML-DSA-65.

## Purpose

This document is the canonical specification for Shekyl's post-quantum
cryptography rollout.

It defines:

- the reboot-only hybrid spend/ownership authorization model
- the hybrid signature algorithms and security goals
- the new transaction format used by the rebooted chain
- canonical serialization rules for hybrid key/signature material
- the exact payload to be signed and verified
- the Rust API contract for keys, signatures and buffers
- what is explicitly deferred until after signatures are stable

This document is source-of-truth for PQC-related implementation work in:

- `rust/shekyl-crypto-pq` — hybrid signatures, KEM, address encoding, per-output derivation
- `rust/shekyl-fcmp` — FCMP++ wrapper with 4-scalar PQC leaf
- `rust/shekyl-wire` — the `TransactionV3` container, `PqcAuth` and the signing preimage
- `rust/shekyl-chain-rules` — consensus verification (CEN-I15, CEN-I18)
- `rust/shekyl-tx-builder` and `rust/shekyl-engine-core` — wallet construction and signing
- `rust/shekyl-scanner` — wallet scanning

Wallet privacy threat-model propagation (pit-of-success vs adversary, T6/T7):
[`docs/THREAT_MODEL_WALLET.md`](THREAT_MODEL_WALLET.md) (FA-9, Round 4).

## Reboot Assumption

Shekyl is treated as a rebooted chain with a new genesis block.

Implications:

- No long-term backward compatibility with legacy transaction authentication is
  required on the rebooted chain.
- We do not need a mixed old/new transaction regime after launch.
- The rebooted chain may require a single new transaction version from launch.
- There is no Monero-era UTXO snapshot to restore. Genesis is a clean Option C
  cut ([`GENESIS_TRANSPARENCY.md`](GENESIS_TRANSPARENCY.md) §4; rule 60).

## Security Goals

Shekyl's phase-1 PQC objective is hybrid protection of the
spend/ownership layer.

This is intentionally stronger than merely adding an extra transaction-wrapper
signature.

In scope for v3:

- make it materially harder for a future quantum attacker to steal funds
- preserve as much of the current privacy schema as practical
- augment the existing privacy machinery rather than replacing it outright

Achieved at genesis:

- FCMP++ replaces CLSAG for membership proofs; per-output PQC keys via
  hybrid KEM keep one output's key from linking to another's (no key reuse).
  **They do not prevent spend→output linkage:** the key revealed at spend
  hashes to the value published for the output at creation (`PL-D1`, [`FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md))
- `pqc_auths` (one entry per input) provides a per-input signature that is
  unforgeable against a quantum adversary **under the key it presents**;
  binding that key to the spent output is the membership argument's job and
  is discrete-log sound until V4 (`PL-D2`, [`FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md) §4)

The chain must remain secure if either:

- classical assumptions still hold and PQ assumptions fail, or
- PQ assumptions hold and classical assumptions fail

**Status of the second clause in v3 (precise, `PL-D2`):** it is met by the
signature layer only. Membership soundness, the leaf's key binding, and
amount binding all rest on the discrete-logarithm assumption; a classical
failure opens all three together, and the ML-DSA-65 layer then authorises
whichever key the forger presents. What survives such a failure is the
Keccak-chained `0x07` record of each output's key (`PL-D3a`), usable by a
transparent claim. The second clause is met in full at the V4 lattice-only
transition, not before.

Therefore, spend authorization must use hybrid verification:

- Ed25519 signature must verify
- ML-DSA signature must verify
- the spend/ownership authorization path is valid only if both succeed

This is deliberately conservative. Hybrid mode increases size and complexity,
but it avoids betting the chain on a single transition-era primitive.

## Algorithm Choices

### Phase 1: Hybrid Spend/Ownership Protection

- Classical component: `Ed25519`
- PQ component: `ML-DSA-65`
- Security rule: hybrid authorization succeeds only if the classical and PQ
  components both verify. Since PR-SA-2 the combiner is **nested**
  (PQ-inner / classical-outer, `HYBRID_SIG_VERSION = 2`), not two independent
  signatures over the same bytes — see **Nested Combiner (v2)** below.

Rationale:

- Ed25519 is already familiar, compact, and easy to integrate.
- ML-DSA-65 targets NIST level 3 style security and is a reasonable transition
  choice for a public chain.
- The combination gives classical and PQ assurance during the migration period.
- The nested shape closes the Bindel–Hale class of combiner weaknesses: a
  verifier that skips the PQ half cannot even reconstruct the classical
  half's message, so a degenerate implementation fails closed instead of
  verifying insecurely.

#### Nested Combiner (v2)

The signing construction (SA-R-1/2/3/5, `docs/design/SIGNATURE_ALIGNMENT.md`;
implementation `rust/shekyl-crypto-pq/src/signature.rs`):

```text
preimage  = cSHAKE256-64(customization = domain, input = scheme_id ‖ message)
σ_pq      = ML-DSA-65.Sign(preimage, ctx = "")        // PQ-inner
σ_ed      = Ed25519.Sign(preimage ‖ σ_pq)             // classical-outer
wire      = HybridSignature { ed25519: σ_ed, ml_dsa: σ_pq }   // sig_version 2
```

- **`domain` is required and non-empty.** Every signing surface has its own
  frozen `SCHEME_DOMAIN_*` string (`shekyl/pqc-auth-tx-v1`,
  `shekyl/pqc-auth-tx-multisig-v1`, the archival emission/attestation/
  serve-credit/bond domains); a signature is valid only on the surface it was
  minted for. `verify_pqc_auth` applies `SCHEME_DOMAIN_PQC_AUTH_TX`, and the
  multisig verifier applies `SCHEME_DOMAIN_PQC_AUTH_TX_MULTISIG`.
  `sign_emission_claim` and `sign_emission_backing_for_output` apply their
  own constants. The spend signer `sign_pqc_auth_for_output` takes the
  domain from its caller, and `shekyl-tx-builder` passes
  `SCHEME_DOMAIN_PQC_AUTH_TX` (SA-R-2).
- **`scheme_id` is inside the signed preimage** (SA-R-5), so cross-scheme
  reinterpretation of a signature's bytes is closed structurally.
- **The preimage is 64 bytes, not 32.** The digest is the signed content, so
  its collision resistance bounds the whole scheme's unforgeability against a
  counterparty who influences message bytes; 32 bytes would cap that at
  2^128, below ML-DSA-65's Category-3 target (compare FIPS 204's HashML-DSA,
  which pairs ML-DSA-65 with ≥384-bit digests). 64 bytes restores 2^256.
- **ML-DSA context is empty** (SA-R-3, KAT-pinned).
- **Verify returns `Result<()>`, never `Result<bool>`** — there is no
  `Ok(false)` for a caller to mishandle (the F1 accepts-invalid class is
  unrepresentable).
- **The version byte is the security boundary** (SA-R-4): the wire length did
  not move between v1 (parallel) and v2 (nested), so parse rejects any
  `sig_version ≠ 2` before the combiner runs. A frozen v1 vector pins the
  rejection (see Test Vectors).

### Phase 2: KEM (Ships at Genesis)

KEM ships at genesis for per-output PQC key derivation. Each transaction
output receives a unique PQC keypair derived from a hybrid KEM exchange,
preventing transaction linkability.

- Classical component: unclamped Montgomery DH over Curve25519 (see
  "X25519 Binding to View Key" and "DH Semantics" below)
- PQ component: `ML-KEM-768` (NIST level 3)
- Combining rule: `HKDF-SHA-512(ikm = X25519_ss || ML-KEM_ss, salt = "shekyl-kem-v1", info = context_bytes)`
- Hybrid KEM ciphertexts are stored in `tx_extra` under a **single**
  `0x06` field (`TX_EXTRA_TAG_PQC_KEM_CIPHERTEXT`): all outputs'
  ciphertexts concatenated in output order, one
  `x25519_ct[32] || ml_kem_ct[1088]` entry (1120 bytes) per output;
  readers slice output `o`'s entry at offset `o × 1120`.

See "Per-Output PQC Key Derivation" section below for the full flow.

### X25519 Binding to View Key

The recipient's X25519 public key is not transmitted in the address. It is
a **derived quantity**: the canonical Edwards→Montgomery image of the
Ed25519 view public key carried in the classical Bech32m segment. Any
conforming implementation MUST derive the X25519 public key via this map;
generating or transmitting an independent X25519 key produces incompatible
`combined_ss` values and breaks interoperability.

**Derivation (public side):**

```
x25519_pub = Edwards_to_Montgomery(view_pub)
           = u where u = (1 + y) / (1 - y) mod p
```

Where `y` is the y-coordinate of the compressed Edwards point `view_pub`,
and `p = 2^255 - 19`. The sign bit (bit 255 of the compressed encoding)
selects between `±x` on the Edwards curve; the Montgomery u-coordinate
depends only on `y`, so both sign variants produce the same `x25519_pub`.

**Derivation (secret side):**

```
x25519_sec = Scalar::from_bytes_mod_order(view_secret_key)
```

The Ed25519 view secret key bytes are interpreted directly as an unclamped
Montgomery scalar. No bit-clearing or bit-setting is applied. This scalar
is already reduced mod `ℓ` (the Ed25519 group order) by construction.

**Rejection rules (public side):**

A conforming implementation MUST reject the following inputs to the
Edwards→Montgomery conversion:

| Input | Reason |
|-------|--------|
| Non-canonical y (≥ p after masking sign bit) | `curve25519-dalek` silently reduces mod p; explicit canonicality check required |
| Decompression failure (y not on curve) | Not a valid Ed25519 point |
| Identity point (y = 1, maps to u = 0) | Montgomery identity; DH output is always zero regardless of scalar |
| u = 0 after conversion | Defense-in-depth; same as identity |

**Why the view key:**

The Ed25519 view public key is already present in every Shekyl address
(classical segment). Deriving X25519 from it adds zero bytes on the wire.
The derivation is the standard birational map used by age, Signal,
WireGuard, and (implicitly) Monero's own stealth-address ECDH. An observer
who knows the address can compute the X25519 public key — but they could
already read the view key, so no new information is revealed. The hybrid
property is preserved: if either X25519 or ML-KEM is secure, `combined_ss`
is secure. Forward secrecy against quantum attack comes from the ML-KEM
component, which is structurally unaffected.

**Implementation:**

- Rust: `shekyl-crypto-pq/src/montgomery.rs` (`ed25519_pk_to_x25519_pk`,
  `ed25519_sk_as_montgomery_scalar`, `is_low_order_montgomery`)
- Test vectors: `docs/test_vectors/PQC_TEST_VECTOR_005_X25519_DERIVATION.json`

### DH Semantics

**This is not RFC 7748 X25519.** Shekyl's classical KEM component performs
Diffie-Hellman over the Montgomery curve Curve25519, but does NOT apply
RFC 7748 scalar clamping (clear bits 0, 1, 2 and 255; set bit 254).

The DH operation is:

```
shared_secret = scalar * MontgomeryPoint
```

Where `scalar` is either:
- **Sender (ephemeral):** `Scalar::from_bytes_mod_order(per_output_seed[0..32])`
- **Recipient (view key):** `Scalar::from_bytes_mod_order(view_secret_key)`

Both scalars are used as-is after `mod ℓ` reduction. Clamping is
incompatible with this design because the view secret key is an Ed25519
scalar already reduced mod `ℓ`; applying RFC 7748 clamping would mutate
it, producing a different scalar on the recipient side than the sender
used to derive the ephemeral shared secret.

**Low-order point rejection (mandatory recipient-side validation rule):**

Before performing DH, the recipient MUST reject low-order Montgomery
points on the ephemeral ciphertext input `kem_ct_x25519`:

```
if (Scalar::from(8) * MontgomeryPoint(kem_ct_x25519)).is_identity():
    reject  // CryptoError::LowOrderPoint
```

This check detects all points of order dividing 8 (the 12 low-order
points on Curve25519's Montgomery form: order 1, 2, 4, and 8). Without
this check, an attacker who publishes a low-order ephemeral point in
`tx_extra` can observe `view_scalar mod 8` (3 bits) through the
recipient's subsequent on-chain behavior. RFC 7748 clamping neutralizes
this by forcing `scalar ≡ 0 mod 8`; since Shekyl does not clamp, explicit
rejection replaces that defense.

On the sender side, the same check is applied as defense-in-depth on the
recipient's derived X25519 public key (to catch conversion bugs). This
check should never trigger for honestly-derived keys.

**Constant-time guarantee:** `curve25519-dalek`'s `Scalar * MontgomeryPoint`
is constant-time regardless of scalar value or point. The low-order check
uses `Scalar::from(8) * point` which is also constant-time.

**Rationale summary:**

| Property | RFC 7748 X25519 | Shekyl's DH |
|----------|----------------|-------------|
| Scalar source | Random 32 bytes, clamped | Ed25519 scalar, reduced mod ℓ, unclamped |
| Cofactor safety | Clamping forces scalar ≡ 0 mod 8 | Explicit low-order point rejection |
| Sender/receiver symmetry | Both clamp independently | Both use unreduced scalars; consistency follows from using the same derivation |
| Constant-time | Yes (per library) | Yes (per `curve25519-dalek`) |

## Curve Tower

FCMP++ membership proofs operate over a curve tower: Ed25519 → Helios → Selene.

The tower structure enables efficient recursive proof composition:

- **Ed25519**: The base curve for output keys, key images, and Pedersen
  commitments. All outputs in the UTXO set are points on Ed25519.
- **Helios**: An intermediate curve whose base field matches Ed25519's scalar
  field. Enables efficient arithmetic over Ed25519 scalars.
- **Selene**: A curve whose base field matches Helios's scalar field,
  completing the cycle back to Ed25519's base field.

The curve tree is a Merkle-like structure where:

- Leaves are 4-tuples of Selene scalars: `{O.x, I.x, C.x, CM.x}`
  (output key x-coordinate, key image x-coordinate, commitment x-coordinate,
  x-coordinate of the PQC leaf commitment `CM = k·G_k + r·J`, `k = H_ℓ(pqc_pk)`).
- Odd-level internal nodes are Helios hash commitments.
- Even-level internal nodes are Selene hash commitments.
- The root is committed in the block header as `curve_tree_root`.

The membership proof is classical: a Generalized Bulletproofs argument over
Helios/Selene whose soundness rests on the discrete-logarithm assumption,
and the leaf's key binding — the in-circuit opening of the spent leaf's
commitment `CM` to the presented key's point (`PL-D3`) — is one of its
constraints. Precisely:

- Against an adversary that cannot compute EC discrete logs, the argument
  binds the presented `pqc_pk` to the spent leaf, and the ML-DSA-65
  signature must be produced under that key.
- Against an adversary that can compute EC discrete logs (a
  cryptographically relevant quantum computer), the membership argument —
  including the leaf binding — is forgeable for any public input, and the
  ML-DSA-65 check then authorises whichever key the forger presents. The
  amount commitments are Pedersen and open under the same assumption.
- The in-circuit binding is therefore load-bearing only against a break of
  Ed25519 that spares Helios and Selene.
- What survives a full discrete-log break is the record committed at
  creation in `tx_extra` `0x07`, Keccak-chained into the block: a
  post-quantum-binding statement of which ML-DSA key the output was created
  for, usable by a transparent claim at the V4 transition, not by a
  hidden-output spend (`PL-D2`, `PL-D3a`, [`FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md) §4).

The FCMP++ proof demonstrates membership and, under the discrete-log
assumption, that the presented key opens the spent leaf's commitment; each
`pqc_auths[i]` proves possession of the ML-DSA-65 secret key for the key
presented. Nothing published per output is a function of the key alone
(`PL-D3`), so the public input `K` does not identify the spent output.

## Per-Output PQC Key Derivation

Each transaction output receives a unique PQC keypair to prevent transaction
linkability. KEM encapsulation is **deterministic** from the transaction's
seed, recipient public keys, and output index. This allows the sender to
re-derive `combined_ss` at proof time from the seed (the wallet keeps its
stored form, `shekyl_crypto_pq::tx_key::StoredTxKey`, in
`TxMetaBlock.tx_keys`) and public data, without caching per-output shared
secrets.

**The transaction's seed.** A transaction draws one 32-byte seed
(`shekyl_crypto_pq::tx_key`). One HKDF-SHA-512 instance over it, with no
salt, gives each secret value the transaction is built from under its own
label:

```
r        = wide_reduce(HKDF-Expand(seed, "shekyl/tx-seed-key-v1", 64))   // mod l
R        = r * G                                // the 0x01 extra field
kem_root = HKDF-Expand(seed, "shekyl/tx-seed-kem-root-v1", 32)
order    = HKDF-Expand(seed, "shekyl/tx-output-order-v2" || block_le64, 64) ...
```

`R` is on the chain, so whoever can take a discrete logarithm reads `r`.
Nothing derives from `r`. The KEM root and the order stream are its siblings
under the seed, and HKDF outputs under different labels tell nothing about
each other or about the seed (HMAC-SHA-512 as a PRF), so reading `r` gives
no output's encapsulation. `r` signs an outbound payment proof and has no
other use. The genesis transaction's seed is a frame of the network's name
and its recipients (`shekyl/genesis-tx-seed-v1`), and a multisig spend's
comes from its intent (`shekyl/multisig-intent-tx-seed-v1`); both split the
same way. Pinned vectors: `docs/test_vectors/TX_SEED_V1.json`, written and
checked by the independent oracle `scripts/kat/tx_seed_oracle.py`.

**A wallet's seed is hedged** (`shekyl_crypto_pq::tx_seed_hedge`). A wallet
never takes its seed from the OS alone. If the OS's generator repeated a draw
(a virtual machine restored from a snapshot), two transactions would share
one seed. They would carry the same `R`, which links them to one sender, and
the same KEM root, so a payment proof that disclosed one seed would open the
other transaction's outputs. So the draw is mixed with the spend it is for,
under a key only the wallet holds:

```
hedge_key = HKDF-SHA-512(salt_for(network), master_seed)
              .expand("shekyl/tx-seed-hedge-key-v1", 32)        // derived once, held by the key owner
output_i  = frame("shekyl/tx-spend-intent-output-v1", network_id, [payee_i, u64_le(amount_i)])
intent    = frame("shekyl/tx-spend-intent-v1", network_id,
                  [key images in the tx's order, output_1 || ... || output_m, u64_le(fee)])
seed      = HKDF-SHA-512(salt = hedge_key, ikm = 32 bytes from the OS)
              .expand("shekyl/tx-seed-hedge-v1" || intent, 32)
```

Spends that land spend different key images, and two builds of one spend
to different payees differ in their outputs, so a repeated draw still gives
each its own seed. A draw an observer could predict still gives no seed
without the hedge key. A failed draw is an error and makes no key. It is
never replaced by zeros, because a transaction seed is key material
(`shekyl_crypto_pq::rng`). The wallet frames that intent and builds those
outputs from one recipient list (`shekyl_tx_builder::outputs::BuiltSpend::hedged`).

A staking persona's spends are hedged the same way under a key of its own.
The staking service holds the persona's custody block and not the master
seed, so the persona's hedge key comes from the block's 64-byte wide spend
seed, never the reduced scalar, under its own label:

```
persona_hedge_key = HKDF-SHA-512(salt_for(network), custody spend seed (64 B))
                      .expand("shekyl/persona-tx-seed-hedge-key-v1", 32)
```

The custody block is per slot, so two slots hold two keys, and a wallet that
derives a persona and a service that loads its block hold the same one. The
bond post, the emission claim and the drain each hedge on their own spend.
The release does not: its key comes from the slot's release seed
(`from_release_seed`), so any restore can rebuild the outputs the bond post
registered. The node's coinbase template has no wallet key and
draws its seed from the OS. Pinned vectors:
`docs/test_vectors/TX_SEED_HEDGE_V1.json`, from the same oracle.

The derivation flow is:

1. **Sender** reads the recipient's ML-KEM-768 encapsulation key from the
   PQC segments of the Bech32m address and derives the recipient's X25519
   public key from the Ed25519 view public key in the classical segment
   (see §X25519 Binding to View Key).
2. **Derive deterministic per-output KEM seed:**
   ```
   fingerprint = SHA3-256(x25519_pk || ml_kem_ek)           // 32 bytes
   info        = fingerprint || output_index_le64            // 40 bytes
   per_output_seed = HKDF-SHA-512(
     ikm  = kem_root,
     salt = "shekyl-output-kem-v1",
     info = info
   )                                                         // 64 bytes
   ```
   The first 32 bytes seed the X25519 ephemeral key; the last 32 bytes seed
   ML-KEM-768 encapsulation. The two halves are one HKDF-Expand block. The
   first is a discrete logarithm of the ephemeral public key the output
   carries; reading it gives nothing of the second, because an
   HMAC-SHA-512 output under an unknown key is indistinguishable from 64
   uniform bytes and no part of it predicts another.
3. **Deterministic Montgomery DH** (see §DH Semantics — not RFC 7748):
   ```
   x25519_eph_scalar = Scalar::from_bytes_mod_order(per_output_seed[0..32])
   x25519_eph_pk     = x25519_eph_scalar * MONTGOMERY_BASEPOINT
   x25519_shared_secret = x25519_eph_scalar * recipient_x25519_pk
   ```
   Sender SHOULD reject `recipient_x25519_pk` if it is a low-order point
   (defense-in-depth; see §DH Semantics).
4. **Deterministic ML-KEM-768 encapsulation:**
   ```
   ml_kem_seed = per_output_seed[32..64]
   (ml_kem_shared_secret, ml_kem_ciphertext) = ML-KEM-768.EncapsFromSeed(recipient_ek, ml_kem_seed)
   ```
   `ml_kem_ciphertext` (1088 bytes) is stored — prefixed by the 32-byte
   X25519 ephemeral key, at this output's offset within the single
   concatenated `tx_extra` `0x06` field (see §Hybrid KEM above).
5. **Combined shared secret:**
   ```
   combined_ss = HKDF-SHA-512(
     ikm  = x25519_shared_secret || ml_kem_shared_secret,
     salt = "shekyl-kem-v1",
     info = ""
   )                                                         // 64 bytes
   ```
6. **Derive per-output secrets** from `combined_ss` (see HKDF Label Registry below).
7. **Derive per-output ML-DSA-65 keypair:**
   ```
   (pqc_pk, pqc_sk) = ML-DSA-65.KeyGen(seed = HKDF-Expand(combined_ss, "shekyl-pqc-output", 32))
   ```
8. **Commit** the PQC leaf commitment `CM = H_ℓ(pqc_pk)·G_k + r·J` (blind
   `r` from the label registry below) as the 4th scalar (`CM.x`) of the curve
   tree leaf for this output, and publish `CM ‖ record` in `tx_extra` `0x07`
   (`PL-D3` / `PL-D3a`).

The recipient reverses steps 3-7 using their ML-KEM-768 decapsulation key and
their Ed25519 view secret as the unclamped Montgomery scalar (see §DH
Semantics). The recipient MUST reject the sender's ephemeral X25519 public
key (`kem_ct_x25519`) if it is a low-order point, before performing DH.

For **coinbase transactions**, the miner self-encapsulates to their own
ML-KEM-768 key, ensuring per-output PQC uniqueness even for miner rewards.

### Proof Helpers

The sender can re-derive `combined_ss` at proof time without storing it:

- **`TxKey::rederive_combined_ss(x25519_pk, ml_kem_ek, output_index)`**
  (the sender's) and **`DisclosedTxKey::rederive_combined_ss`** (an outbound
  proof's verifier, over the key the proof discloses): Replays steps 2-5 above. Returns `(combined_ss, x25519_eph_pk, ml_kem_ct)`.
  The verifier compares `x25519_eph_pk` and `ml_kem_ct` against on-chain data
  for integrity.

- **`derive_proof_secrets(combined_ss, output_index)`**: Returns the proof
  secrets projection `ProofSecrets(ho, y, z, k_amount)`. This is the ONLY
  function that converts `combined_ss` into values that leave Rust in the
  proof path. TX proofs use all four fields; reserve proofs use `ho`, `y`,
  `k_amount` (z omitted from wire format per the HKDF binding argument).
  Does NOT return `ml_dsa_seed`, `ed25519_pqc_seed`, or `amount_tag`.

- **`derive_output_key(combined_ss, spend_key, output_index)`**: Computes
  `O = ho*G + B + y*T`. Validates `spend_key` is on the prime-order subgroup.

- **`recover_recipient_spend_pubkey(combined_ss, output_key, output_index)`**:
  Computes `B' = O - ho*G - y*T` (primary spend point recovery at scan time).
  Validates the recovered point is prime-order and non-identity.

- **`decrypt_amount(combined_ss, enc_amount, amount_tag, output_index)`**:
  Decrypts the amount and verifies the `amount_tag`.

- **Label encryption (5-T, FA-11):** `construct_output` always XOR-encrypts an
  8-byte **plaintext** under per-output `k_label`. Launch default plaintext is
  the sentinel block `0xFF…` (`SENTINEL_PLAINTEXT`); on-wire `enc_label` bytes
  are **unique per output** (never literal `0xFF` on wire). Scan verifies
  HKDF-derived `label_tag` (integrity tag, same role as `amount_tag` — not a
  sentinel/category flag), then decrypts `enc_label`; cooperative tags use
  `wire_version = 0x01` per `docs/design/SUBADDRESS_UNDER_PQC.md` §5.7.11.

- **`compute_output_key_image(combined_ss, output_index, spend_secret, hp_of_O)`**:
  Derives `ho` internally and computes `I = x * Hp(O)` where `x = ho + b`.
  Returns both the key image and spend secret `x`. `Hp(O)` is the caller's
  `biased_hash_to_point(O)` (`shekyl-curve-generators`); the scanner computes
  it in `rust/shekyl-scanner/src/scan.rs`.

- **`compute_output_key_image_from_ho(ho, spend_secret, hp_of_O)`**: Variant
  for the `tx_source_entry` boundary where `ho` has already been extracted.

### HKDF Label Registry

All per-output secrets are derived via HKDF-SHA-512. Three derivation contexts
exist: the KEM seed derivation (from the transaction's KEM root), the primary combined-SS
derivation (from `combined_ss`), and a secondary X25519-only derivation for
fast wallet scanning.

**The transaction seed's split (no salt, IKM the seed):**

| Value | Info string | Output | Notes |
|-------|-------------|--------|-------|
| `r` | `shekyl/tx-seed-key-v1` | 64 B | mod l (wide); `R = r·G` is the `0x01` extra field |
| `kem_root` | `shekyl/tx-seed-kem-root-v1` | 32 B | the IKM of the KEM seed derivation below |
| output order stream | `shekyl/tx-output-order-v2` &#124;&#124; block\_le64 | 64 B per block | read as little-endian u32 words for the output shuffle |

**A wallet's and a persona's hedged seed (above):**

| Value | Info string | Output | Notes |
|-------|-------------|--------|-------|
| hedge key | `shekyl/tx-seed-hedge-key-v1` | 32 B | salt `salt_for(network)`, IKM the master seed; held by the key owner |
| persona hedge key | `shekyl/persona-tx-seed-hedge-key-v1` | 32 B | salt `salt_for(network)`, IKM the custody block's 64-byte wide spend seed; held with the persona's custody keys |
| seed | `shekyl/tx-seed-hedge-v1` &#124;&#124; intent | 32 B | salt the hedge key, IKM 32 bytes from the OS |

- KAT vectors: `docs/test_vectors/TX_SEED_V1.json`, `docs/test_vectors/TX_SEED_HEDGE_V1.json`, `docs/test_vectors/TX_OUTPUT_ORDER_V2.json`

**KEM seed derivation (from `kem_root`):**

| Secret | Salt | Info string | Output | Notes |
|--------|------|-------------|--------|-------|
| `per_output_seed` | `shekyl-output-kem-v1` | SHA3-256(x25519\_pk &#124;&#124; ml\_kem\_ek) &#124;&#124; index\_le64 | 64 B | First 32B = X25519 eph seed, last 32B = ML-KEM encaps seed |

- `fips203` is pinned to `=0.4.3` (exact) because `DummyRng::fill_bytes =
  unimplemented!()` pattern means a minor-version bump could panic at runtime.
- KAT vectors: `docs/test_vectors/KEM_DERIVE_V1_KAT.json`

**Primary derivation (combined shared secret):**

| Secret | Salt | Info string | Output | Reduction |
|--------|------|-------------|--------|-----------|
| `ho` (x-derivation) | `shekyl-output-derive-v1` | `shekyl-output-x` &#124;&#124; index\_le64 | 64 B | mod l (wide) |
| `y` (T-component) | `shekyl-output-derive-v1` | `shekyl-output-y` &#124;&#124; index\_le64 | 64 B | mod l (wide) |
| `z` (commitment mask) | `shekyl-output-derive-v1` | `shekyl-output-mask` &#124;&#124; index\_le64 | 64 B | mod l (wide) |
| `k_amount` | `shekyl-output-derive-v1` | `shekyl-output-amount-key` &#124;&#124; index\_le64 | 32 B | raw |
| `k_label` | `shekyl-output-derive-v1` | `shekyl-output-label-key` &#124;&#124; index\_le64 | 32 B | raw |
| `view_tag_combined` | `shekyl-output-derive-v1` | `shekyl-output-view-tag-combined` &#124;&#124; index\_le64 | 1 B | first byte |
| `amount_tag` | `shekyl-output-derive-v1` | `shekyl-output-amount-tag` &#124;&#124; index\_le64 | 1 B | first byte |
| `label_tag` | `shekyl-output-derive-v1` | `shekyl-output-label-tag` &#124;&#124; index\_le64 | 1 B | first byte |
| `ml_dsa_seed` | `shekyl-output-derive-v1` | `shekyl-pqc-output` &#124;&#124; index\_le64 | 32 B | raw |
| `r` (PQC leaf-commitment blind, `PL-D3`) | `shekyl-output-derive-v1` | `shekyl-pqc-leaf-blind` &#124;&#124; index\_le64 &#124;&#124; ctr (1 B guard counter) | 64 B | mod l (wide) |
| `r_h` (PQC record blind, `PL-D3a`) | `shekyl-output-derive-v1` | `shekyl-pqc-leaf-record-blind` &#124;&#124; index\_le64 | 32 B | raw |

**cSHAKE256 customizations on the leaf path (`PL-D3`; registry mechanism 1):**
`shekyl/pqc-leaf-key-v1` (`k = H_ℓ(pqc_pk)`: 64-byte read reduced mod l) and
`shekyl/pqc-leaf-record-v2` (`record = cSHAKE256(pqc_pk ‖ a ‖ amount_le_u64 ‖ r_h)`,
32 B; `a` the recipient's claim anchor, `OKC-D2`).

**Secondary derivation (ML-KEM shared secret only, wire pre-filter — FA-6):**

| Secret | Salt | Info string | Output | Reduction |
|--------|------|-------------|--------|-----------|
| `view_tag_prefilter` (wire `view_tag`) | `shekyl-view-tag-prefilter-v1` | `shekyl-view-tag-prefilter` &#124;&#124; index\_le64 | 1 B | first byte |

- `index_le64` is the output index as a little-endian 8-byte integer.
- "wide reduce" means expanding 64 bytes via HKDF-Expand, then reducing
  mod Ed25519 scalar order `l` using `Scalar::from_bytes_mod_order_wide`.
- Test vectors: `docs/test_vectors/PQC_OUTPUT_SECRETS.json`
- Reference implementation: `tools/reference/derive_output_secrets.py`
- Rust implementation: `rust/shekyl-crypto-pq/src/derivation.rs`

### Security Properties of the Derivation

#### y == 0 Defense-in-Depth

The secret scalar `y` (T-component of the two-component output key `O = ho*G + B + y*T`)
must never be zero. If `y == 0`, the output key degenerates to the single-component form
`O = ho*G + B`, losing the security properties of the two-component construction.

**Defense stack:**

1. **Construction-time Rust assert** (`derivation.rs:223-224`):
   `assert!(y != [0u8; 32])` panics at output construction if HKDF produces a zero y
   scalar. This is `assert!`, not `debug_assert!` — Rust compiles it in all build
   profiles including release. Hard crash, not a debug-only check.

2. **Receiver-side independent verification**: `derive_output_secrets` is called by both
   `construct_output` (sender) and `scan_output` / `scan_output_recover` (receiver). The
   receiver independently hits the same `assert!(y != [0u8; 32])` on every scan. A
   malicious sender who bypassed their own assert (e.g., patched binary producing y=0
   outputs) would still trip the receiver's assert before the output is marked spendable.
   This is the closest thing to a "wire check" — the receiver re-derives y from the KEM
   shared secret and crashes if it's zero, preventing the degenerate output from entering
   the wallet's transfer set.

3. **Probabilistic impossibility**: `y` is derived from 64 bytes of HKDF-SHA-512 output
   reduced mod l (Ed25519 scalar order, ~2^{252.2}). The probability of the reduction
   yielding exactly zero is ~2^{-252}. This is computationally infeasible to trigger or
   exploit.

4. **Fuzz coverage**: All fuzz targets that exercise `construct_output` and
   `scan_output_recover` transitively call `derive_output_secrets`, hitting the assert
   with random inputs on both sender and receiver paths.

**Why a consensus-level y == 0 check is impossible**: `y` is a secret scalar derived from
`combined_ss`, which is only known to the sender and recipient. The on-chain output key
`O = ho*G + B + y*T` is an elliptic curve point — without the discrete log, a verifier
cannot extract `y` from `O`. The commitment `C = z*G + amount*H` does not involve `y`.
Therefore, no purely on-chain structural check for `y == 0` exists.

The consensus layer's `check_commitment_mask_valid` rejects `z == 0` and `z == 1` because
`z` controls the commitment mask which IS indirectly observable (trivial commitments are
distinguishable). The `y` scalar has no analogous on-chain observable effect. The defense
relies on both endpoints (sender and receiver) executing the same `derive_output_secrets`
code path, which is enforced by the protocol: the receiver must re-derive all secrets from
the KEM shared secret to decrypt the output.

#### Malformed KEM Ciphertext Handling

`scan_output_recover` fails closed on malformed ciphertexts through layered checks:

- **Structurally invalid** (wrong length, unparseable): Caught by length checks and
  `CipherText::try_from_bytes` → `Err(DecapsulationFailed)`.
- **Structurally valid but corrupted** (correct length, wrong content): ML-KEM-768 uses
  **implicit rejection** per FIPS 203 — `try_decaps` returns a pseudorandom shared secret
  (constant-time, no timing leak) rather than an error. This wrong SS propagates through
  HKDF and produces incorrect output secrets. Two downstream checks catch the mismatch:
  - `amount_tag` verification rejects ~99.6% (255/256) of corruptions cheaply before any
    point arithmetic. This is a **fast pre-filter**, not the soundness barrier.
  - `commitment` algebraic check `C == z*G + amount*H` is the **actual soundness barrier**.
    The wrong HKDF output produces a wrong `z` scalar and wrong `k_amount`. For the check
    to pass, the corrupted KEM ciphertext would need to produce a `combined_ss` that, after
    HKDF, yields the exact `(z, k_amount)` pair that satisfies the Pedersen commitment
    equation for the on-chain `C` — computationally infeasible.
  - `output_key` algebraic check `O == ho*G + B + y*T` (`scan_output` only) provides an
    independent second barrier using different HKDF-derived scalars (`ho`, `y`).

The 1-in-256 `amount_tag` pass-through is harmless: the commitment check closes it
unconditionally. An auditor should treat `amount_tag` as a performance optimization (avoids
two point multiplications on 255/256 of corruptions), not as a security gate.

No panics, no timing leaks, always returns `Err(CryptoError::...)`. Fuzz coverage:
`fuzz_scan_malformed_ct` exercises corrupted, truncated, and random ML-KEM ciphertexts
through the full scan path with a valid wallet KEM secret. Tests 1 and 4 preserve the
X25519 ephemeral key (ensuring the view-tag pre-filter matches) so the fuzzer reaches the
ML-KEM decapsulation and downstream algebraic checks. Test 3 corrupts the X25519 key to
separately exercise the view-tag rejection path.

#### View-Tag Pre-Filter (FA-6)

The wire `view_tag` is `derive_view_tag_prefilter(ml_kem_ss, output_index)` — keyed on
ML-KEM shared secret only (T6). The scanner runs **ML-KEM decap on every output**, compares
the pre-filter byte, then on match runs X25519 ECDH and the full recovery chain:

1. ML-KEM-768 decapsulation (universal)
2. View-tag pre-filter compare
3. X25519 ECDH (on match)
4. HKDF / amount_tag / label_tag / decrypt / commitment open / PQC keygen

~255/256 outputs still pay decap but skip X25519 and downstream work. The tag is not
computable from view-half or quantum-recovered view scalar alone.

An attacker grinding tags without `ml_kem_dk` cannot predict the filter byte. Each match
triggers the complete verification chain including commitment opening. The tag reveals no
information beyond what the attacker already has
(the X25519 ephemeral key is on-chain).

**Independence of algebraic checks**: The two verification equations use different HKDF
labels and different scalar families:

- **Output key check**: `O == ho*G + B + y*T` uses `ho` (label `shekyl-output-x`) and
  `y` (label `shekyl-output-y`).
- **Commitment check**: `C == z*G + amount*H` uses `z` (label `shekyl-output-mask`) and
  `k_amount` (label `shekyl-output-amount-key`) for amount recovery.

An attacker who induced a collision on one set of HKDF labels (already computationally
infeasible against SHA-512) would gain zero advantage against the other check — the labels
produce independent pseudorandom outputs. This is not "two checks of the same thing" but
two structurally independent verification gates derived from disjoint key material.

#### Wallet Cache Version Gate (PR-wallet Requirement)

The wallet cache envelope (`cache_file_data`) currently has no pre-decryption version field.
When PR-wallet bumps the serialization version for two-component key support, old-format
wallets will decrypt successfully (same key derivation) but fail during deserialization with
a generic error.

**PR-wallet must add a plaintext `cache_format_version` to the `cache_file_data` envelope**,
checked before XChaCha20 decryption, to produce a clear error: "Wallet cache format too
old — delete cache and resync from seed."

**AAD binding (mandatory)**: The `cache_format_version` field is an unauthenticated plaintext
input. To prevent version-confusion attacks (an attacker flips the version byte on disk to
trigger a different decode path that happens to parse), the version byte MUST be included in
the XChaCha20-Poly1305 AAD (Additional Authenticated Data). On load, verify the version
before decryption, then include it in the AAD during decryption — if an attacker tampers
with the version, Poly1305 authentication fails. This is cheap to implement and prevents an
entire class of envelope manipulation bugs.

**Hard policy — no migration, resync only**: When the cache format version is too old, the
wallet refuses to load and instructs the user to delete the cache and resync from seed.
**There is no in-place migration path.** Migration code is a permanent attack surface for a
one-time problem. Since Shekyl starts at v3-from-genesis with no legacy user base carrying
forward years of wallet state, resync-from-seed is always correct and safe. PR-wallet must
not introduce migration logic. If a future hard fork requires a cache format bump, the same
delete-and-resync policy applies.

## Address Format

Shekyl uses a three-segment Bech32m encoding, where each segment stays
within Bech32m's proven checksum detection range (<1023 characters):

```
<classical_bech32m> / <pqc_a_bech32m> / <pqc_b_bech32m>
```

Example structure:
```
shekyl1<version 0x01><spend_key 32B><view_key 32B><msg_sign_pk 48B><claim_anchor 32B><ek_bind_tag 16B><checksum>
/skpq1<ml_kem_first_592B><checksum>
/skpq21<ml_kem_last_592B><checksum>
```

| Segment | HRP | Raw bytes | Bech32m chars (approx) |
|---|---|---|---|
| Classical | `shekyl` | 1 + 64 + 48 + 32 + 16 = 161 | ~271 |
| PQC-A | `skpq` | 592 | ~956 |
| PQC-B | `skpq2` | 592 | ~957 |
| **Total** | — | **1345** | **~2186** |

Design notes:

- The version byte (`0x01`) enables future address format upgrades (e.g.,
  a compact registry-backed form — tracked in `FOLLOWUPS.md`, "Solo address
  registry", a genesis-consensus decision, not scheduled).
- The classical segment alone (`shekyl1...`), **without** the 16-byte
  `ek_bind_tag` (145 B, ~245 chars), is sufficient for view-only wallets,
  human identification, and scanning infrastructure. It is a non-payable
  label; the tag exists only to bind PQC segments, which the label lacks.
- The `/`-separated PQC segments carry the ML-KEM-768 encapsulation key
  (1184 bytes) needed for per-output PQC key derivation. The X25519 public
  key is **not** transmitted in the address; it is derived from the Ed25519
  view public key in the classical segment via the canonical
  Edwards→Montgomery map (see §X25519 Binding to View Key). This means the
  PQC segments carry ML-KEM material exclusively. (The `(B, V, x25519_pk,
  ml_kem_ek)` tuple in `SUBADDRESS_UNDER_PQC.md` §5.7.4 lists `x25519_pk` as
  a *derived* capability, not a carried field — it is not in the payload.)
- **`ek_bind_tag` binds the PQC segments to the classical segment.** The full
  address's classical segment carries `frame("shekyl/ek-bind-v2", name_id,
  [ml_kem_ek])[..16]`, framed under the network's name, so a segment moved
  under another network's prefixes fails its tag. Each segment has an independent Bech32m checksum that
  detects corruption *within* a segment but nothing *across* them; without the
  tag, a spliced address (classical from one party, PQC from another) decodes
  clean and a payer builds an output to a mismatched encapsulation key (funds
  lost, undetected). Decode reconstructs `ml_kem_ek` from the PQC segments and
  rejects on mismatch. It is a splice/transcription detector (16 bytes: 2^128
  classical, 2^64 Grover), not a cryptographic binding against a preimage
  adversary who could substitute the whole address anyway.
- **`claim_anchor` names the account's claim keys.** It is the 32-byte
  frame, under the network's name, of the account's two claim public keys
  (`PQ_OUTPUT_KEY_CUSTODY.md` §12.1, §12.2). A payer writes it into each
  output's PQC leaf record, so that the output can be claimed only by the
  holder of those keys. An anchor that is not the name frame of its two keys
  can be written into a record but can never be claimed, since a claim's
  verifier recomputes the frame with the network's name_id. An address in
  the layout before the anchor decodes completely, checksums included, and
  is refused as from an earlier Shekyl version.
- The three-segment design ensures each individual Bech32m string stays
  within the proven error-detection range of the Bech32m checksum polynomial —
  an invariant now pinned by `const _` compile-time asserts in `address.rs`, so
  a future key-size increase becomes a build error rather than a KAT surprise.
- Addresses are too long for QR codes at standard error correction levels.
  Wallets should support URI-based sharing and clipboard operations. A future
  compact address format (a registry-backed 67-char name) is a tracked
  genesis-consensus follow-up, not a committed plan.
- Implementation: `rust/shekyl-address/src/address/mod.rs` (`ShekylAddress`
  type with `encode()`, `decode()`, `encode_classical_display()` methods).

## Why `tx_extra` Is Not Used

Hybrid spend/ownership material must not be stored in `tx_extra`.

Reasons:

1. `tx_extra` is already part of the serialized transaction prefix, so placing
   the signature there creates a self-reference problem.
2. Current `tx_extra` limits are too small for ML-DSA-sized payloads.
3. `tx_extra` is intended for auxiliary metadata, not primary spend/ownership
   authorization material.
4. A rebooted chain lets us adopt a cleaner structure directly instead of
   extending a path that was not designed for PQ-sized payloads.

`tx_extra` remains available for existing wallet-scanning and metadata uses,
but not for hybrid authorization material itself.

## Hybrid Model for v3

The v3 design is an augmentation strategy, not a full privacy rewrite.

The intended split is:

- existing privacy layer remains in place as much as practical
- spend/ownership authorization gains a hybrid classical + PQ layer
- transaction-level wrapper fields exist to carry and bind the hybrid
  authorization data, but they are not the main security boundary

In plain terms:

- FCMP++ replaces CLSAG entirely from genesis, providing full-chain
  membership proofs with complete UTXO-set anonymity
- `pqc_auths` remains the hybrid spend authorization layer, ensuring quantum
  resistance for ownership verification

## Ownership and Spend Authorization

Phase-1 requirement:

- hybrid keys/signatures must be tied to recipient ownership and spend
  authorization
- a detached transaction-wrapper signature alone is not sufficient

This means the PQ layer must answer the actual ownership question:

- who is authorized to spend this output?

not just the weaker authenticity question:

- who signed this serialized transaction blob?

### Practical v3 rule

For v3, Shekyl will preserve the existing privacy machinery where practical,
but the spend path must incorporate hybrid-controlled ownership material.

That is, the system must be designed so that breaking the classical side alone
is not enough to authorize a spend.

Exact binding details are still implementation work, but the design intent is
fixed:

- hybrid protection belongs to the spend/ownership layer
- transaction wrapper signatures only support that binding

### FCMP++ and PQC ownership binding

FCMP++ solves the anonymous per-input PQC ownership verification problem.
Each curve tree leaf contains 4 scalars: `{O.x, I.x, C.x, CM.x}`.
The 4th scalar is the x-coordinate of a Pedersen commitment
`CM = k·G_k + r·J` to the output's PQC key scalar `k = H_ℓ(pqc_pk)`, opened
in-circuit during the FCMP++ membership proof. This binds PQC ownership to
the UTXO without revealing which output is being spent -- the full UTXO set
serves as the anonymity set -- and without publishing any function of the
key (`PL-D3`).

The binding works as follows:

- When an output is created, the sender derives a per-output PQC keypair via
  hybrid KEM (X25519 + ML-KEM-768) and commits `CM = H_ℓ(pqc_pk)·G_k + r·J`
  as the 4th leaf scalar in the curve tree (`CM ‖ record` in `tx_extra` `0x07`).
- When spending, the FCMP++ proof demonstrates that the referenced leaf
  exists in the curve tree and that its commitment opens to the point of the
  key presented in `pqc_auths[i]`, without revealing which leaf.
- Each `pqc_auths[i]` entry then provides the hybrid Ed25519 + ML-DSA-65
  signature for that input, proving knowledge of the corresponding PQC secret key.
- An attacker who cannot compute EC discrete logs cannot substitute a
  different PQC key: the in-circuit opening binds the leaf's committed key
  to the membership proof under that assumption. An attacker who can compute
  them can forge the proof for a key of their own choosing (`PL-D2`).

## Transaction Format

### Version

The rebooted chain introduces `TransactionV3` as the required user transaction
format.

High-level rule:

- user transactions on the rebooted chain use `version = 3`
- older user transaction formats are not accepted on the rebooted chain
- genesis coinbase remains a special case as usual

### Structure

`TransactionV3` keeps the existing CryptoNote-style prefix and FCMP++ body, but
adds a dedicated hybrid authorization structure outside `tx_extra`.

The FCMP++ type for user transactions is `CTTypeFcmpPlusPlusPqc = 1`. This is
Shekyl's only non-coinbase CT type. It replaces CLSAG ring signatures with
FCMP++ membership proofs, uses Bulletproof+ range proofs, and adds a
`referenceBlock` field to `CtSigBase` anchoring the proof to a specific curve
tree snapshot. The prunable section carries `curve_trees_tree_depth` and an
opaque `fcmp_pp_proof` blob instead of CLSAGs.

Coinbase transactions continue to use `CTTypeNull = 0`.

Conceptually:

```text
TransactionV3 {
  prefix: TransactionPrefixV3
  ct_signatures: CtSig          // type = CTTypeFcmpPlusPlusPqc (1)
  pqc_auths: std::vector<PqcAuthentication>   // one per input (pqc_auths.size() == vin.size())
}
```

Coinbase and block-level note:

- `pqc_auths` is required for user transactions (`vin[0] != txin_gen`) on the
  rebooted chain. Each input has its own `PqcAuthentication` entry
  (`pqc_auths.size() == vin.size()`).
- Miner transactions (coinbase) are explicitly excluded from `pqc_auths`
  serialization and verification. Coinbase KEM self-encapsulation ensures
  per-output PQC key uniqueness.
- Block construction includes a `curve_tree_root` consensus commitment in
  the block header.

Where:

```text
TransactionPrefixV3 {
  version
  unlock_time
  vin
  vout
  extra
}

PqcAuthentication {
  auth_version
  scheme_id
  flags
  hybrid_public_key
  hybrid_signature
}
```

### Field Semantics

- `auth_version`: version for the PQ authorization container
- `scheme_id`: identifies the hybrid scheme (see scheme registry below)
- `flags`: reserved for future optional features; must be zero in phase 1
- `hybrid_public_key`: canonical `HybridPublicKey` (Ed25519 pubkey || ML-DSA-65
  public key) binding spend/ownership authorization to hybrid verification
- `hybrid_signature`: dual signature over the canonical signing payload

### Scheme Registry

| `scheme_id` | Name | Status | Description |
|---|---|---|---|
| 0 | (reserved) | — | Invalid / unassigned |
| 1 | `ed25519_ml_dsa_65` | **Active (HF1)** | Single-signer hybrid spend authorization |
| 2 | `ed25519_ml_dsa_65_multisig` | **Active (HF1)** | M-of-N hybrid signature list; see `docs/PQC_MULTISIG.md` |
| 3 | `lattice_threshold_composite` | **Reserved (V4)** | Lattice-based composite threshold; see `docs/PQC_MULTISIG.md` |

For `scheme_id = 1`, the `PqcAuthentication` fields are as defined above.
For `scheme_id = 2`, the container is extended with signer count, threshold,
and arrays of keys/signatures. The canonical format is specified in
`docs/PQC_MULTISIG.md`.

## Canonical Serialization

### General Rules

Canonical encoding is mandatory. Equivalent semantic values must serialize to
exactly one byte representation.

Rules:

- all integer discriminator fields use little-endian fixed-width encoding unless
  otherwise specified
- variable-length binary blobs use `u32 length || bytes`
- no optional trailing fields in phase 1
- reserved bytes/flags must be zero
- unknown `scheme_id` values are invalid
- malformed lengths or oversized blobs are invalid

### Canonical Encoding: `HybridPublicKey`

Phase-1 encoding order:

```text
HybridPublicKey {
  u8  key_version
  u8  scheme_id
  u16 reserved
  u32 ed25519_len
  [ed25519_len] ed25519_bytes
  u32 ml_dsa_len
  [ml_dsa_len] ml_dsa_bytes
}
```

Phase-1 constraints:

- `key_version = 1`
- `scheme_id = 1` means `Ed25519 + ML-DSA-65`
- `reserved = 0`
- `ed25519_len = 32`
- `ml_dsa_len` must match the selected ML-DSA public key length exactly

### Canonical Encoding: `HybridSignature`

Phase-1 encoding order:

```text
HybridSignature {
  u8  sig_version
  u8  scheme_id
  u16 reserved
  u32 ed25519_sig_len
  [ed25519_sig_len] ed25519_sig_bytes
  u32 ml_dsa_sig_len
  [ml_dsa_sig_len] ml_dsa_sig_bytes
}
```

Phase-1 constraints:

- `sig_version = 2` — the nested-combiner version (PR-SA-2). `sig_version = 1`
  named the retired parallel construction; the byte layout and total length
  are identical, so this version byte is the **only** old/new discriminator
  and parse rejects any other value (SA-R-4).
- `scheme_id = 1`
- `reserved = 0`
- `ed25519_sig_len = 64`
- `ml_dsa_sig_len` must match the selected ML-DSA signature length exactly

### Canonical Encoding: `PqcAuthentication`

```text
PqcAuthentication {
  u8  auth_version
  u8  scheme_id
  u16 flags
  HybridPublicKey ownership_key
  HybridSignature signature
}
```

Phase-1 constraints:

- `auth_version = 1`
- `scheme_id = 1`
- `flags = 0`

## Signed Payload Definition

The signature must not sign itself.

Therefore the signed payload is defined as:

```text
signed_payload =
  cn_fast_hash(
    serialize(TransactionPrefixV3)
    || serialize(CtSigningBody)
    || H(serialize(CtSigPrunable))
    || serialize(PqcAuthHeader)
    || H(pqc_pk_0) || H(pqc_pk_1) || ... || H(pqc_pk_{N-1})
  )
```

Where:

- `TransactionPrefixV3` is the full serialized transaction prefix, including
  `extra`
- `CtSigningBody` is the non-PQC FCMP++ body data required to bind the actual
  transaction economics, outputs, and spend semantics (see layout below)
- `H(serialize(CtSigPrunable))` is `cn_fast_hash` of the serialized prunable
  data (`fcmp_pp_proof`, `pseudoOuts`, `curve_trees_tree_depth`,
  `BulletproofPlus`), binding the signature to the FCMP++ proof
- `H(pqc_pk_i)` is `cn_fast_hash` of the `hybrid_public_key` blob for each
  input, binding each signature to all inputs' authorized PQC keys
- `PqcAuthHeader` is:

```text
PqcAuthHeader {
  auth_version
  scheme_id
  flags
  hybrid_public_key
}
```

### CtSigningBody Layout

`CtSigningBody` is the output of `CtSig.serialize_ctsig_base(ar, num_inputs, num_outputs)`.
It comprises the base (non-prunable) FCMP++ structure: type, message,
pseudoOuts/ecdhInfo as applicable, and `referenceBlock` (the block height
anchoring the FCMP++ curve tree snapshot, validated within `[tip - 100, tip - 2]`).
This is the same byte sequence used as the base RCT component in the v3
transaction hash calculation.

### Measured Sizes (Phase 1)

Measured from canonical serialization output in
`docs/test_vectors/PQC_HYBRID_V2_KAT.json` (identical to the v1-era
measurements — the v1→v2 combiner change did not move the wire):

- `HybridPublicKey` canonical bytes: `1996` bytes
- `HybridSignature` canonical bytes: `3385` bytes
- `pqc_auth` body contribution (single-signer, per input): **`5389`**
  bytes — oracle `tx_fee_model::pqc_auth_weight()` =
  `auth_version` + `scheme_id` + `flags(u16)` +
  `varint(pk_len)‖pk` + `varint(sig_len)‖sig`
  (`1+1+2 + 2+1996 + 2+3385`). Summing only the fixed header fields
  plus the two blob lengths (omitting the two length varints) under-
  counts by two bytes and is **not** the fee/weight figure.

The measured values match the canonical field layout:

- `HybridPublicKey`: `1 + 1 + 2 + 4 + 32 + 4 + 1952 = 1996`
- `HybridSignature`: `1 + 1 + 2 + 4 + 64 + 4 + 3309 = 3385`

### Test Vectors (Phase 1)

Canonical vector material is published in:

- `docs/test_vectors/PQC_HYBRID_V2_KAT.json` — the **positive** v2 material:
  one pinned keypair and, for each ratified signing surface, a pinned nested
  (v2) signature over one shared message. Validated by
  `rust/shekyl-crypto-pq/tests/kat_hybrid_v2.rs`, which asserts every vector
  verifies under its own surface domain, **rejects** under every other
  surface's domain (SA-R-2 cross-surface separation), and that the pinned
  domain strings still equal the Rust `SCHEME_DOMAIN_*` constants. Regenerate
  with the file's `#[ignore]` writer — it is idempotent while the
  construction is unchanged.
- `docs/PQC_TEST_VECTOR_001.json` — the **frozen v1 negative** fixture
  (never regenerated): a parallel-construction signature from before SA-R-4's
  version bump. `frozen_v1_vector_is_rejected_at_parse`
  (`rust/shekyl-crypto-pq/src/signature.rs`) asserts it is refused at parse —
  the round's security boundary, proven by a signature that once verified.

Importantly:

- `hybrid_signature` is excluded from the payload
- the ownership material is included in the payload to prevent substitution
- `extra` is still covered because it remains part of the prefix

## Verification Rule

For `TransactionV3`, validation succeeds only if all of the following succeed:

1. standard transaction structural checks
2. existing privacy-layer checks required for the chosen v3 scheme
3. canonical PQC field decoding — this is where `sig_version ≠ 2` is rejected
   (SA-R-4), before any combiner logic runs
4. ownership/spend binding checks for the hybrid authorization material
5. the nested hybrid verify over the signed payload, under the surface's
   scheme domain (`shekyl/pqc-auth-tx-v1` for tx per-input auth):
   - `preimage = cSHAKE256-64(domain, scheme_id ‖ signed_payload)`
   - `ML-DSA.verify(preimage, ml_dsa_sig, ml_dsa_pub)` — PQ-inner first
   - `Ed25519.verify(preimage ‖ ml_dsa_sig, ed25519_sig, ed25519_pub)` —
     classical-outer

Verification is fail-closed: any failing step invalidates the spend
authorization, and the verify API returns `Result<()>` (no boolean for a
caller to mishandle). A verifier that skips the PQ half cannot reconstruct
the classical-outer message, so both halves are always exercised.

## Wallet and Scanning Notes

The wallet must keep two ideas separate:

- transaction ownership/scanning data
- transaction wrapper/authentication data

Rules:

- stealth-address and tx pubkey scanning metadata can remain in `extra`
- hybrid authorization data lives in `pqc_auths`
- wallet construction must build the transaction body first, then compute the
  signed payload, then attach each input's hybrid signature in `pqc_auths[i]`
- wallet restore and scanning logic must not assume PQ keys replace one-time
  address derivation keys
- the wallet must not treat a detached hybrid signature as sufficient proof of
  spend authority on its own

PQC spend/ownership authorization works alongside the FCMP++ membership proof
layer. FCMP++ provides full-chain anonymity; `pqc_auths` provides quantum-resistant
spend authorization. Stealth addresses and one-time output derivation remain
part of the privacy stack.

V3.0 ships **one reusable primary address per account** (End-state 5); on-chain
privacy is per-output, not per-address rotation. Product and adversary framing:
[`THREAT_MODEL_WALLET.md`](THREAT_MODEL_WALLET.md).

### Cooperative attribution foundation pin (FA-10)

**Adopted 2026-05-31** per [`docs/design/SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md)
§6.4. **5-T-substrate** is the genesis path; **5-N** (off-chain label only) is
withdrawn for V3.0.

> Shekyl commits at genesis to **Priority-2-clean cooperative attribution
> substrate**: every output carries a fixed-size encrypted label field
> (`enc_label` + `label_tag`, §5.7.11 in SUBADDRESS). Plaintext is either a
> logical tag or `SENTINEL_PLAINTEXT`, indistinguishable on wire. Wallet UX for
> payment requests and meaningful tags is **not** required at launch;
> **sentinel-only wallets are consensus-valid.**

| Track | Wire | Wallet at V3.0 launch |
|-------|------|----------------------|
| ~~**5-N**~~ | Off-chain label only | Not V3.0 |
| **5-T-substrate** | Mandatory uniform slot + sentinel always | Sentinel-only; meaningful `REQUEST` tags + reconcile UX behind **product flag** |

**What "optional behind a gate" means (and does not):**

- **Means:** wallet feature flag for meaningful tags + reconcile UX.
- **Does not mean:** optional presence of the slot on wire, URI flag to skip
  memo, or delayed network activation — any of those would require a fork to
  add the slot later (§4.9 fatal in SUBADDRESS).

Adversary and phishing surfaces for leaked addresses: [`THREAT_MODEL_WALLET.md`](THREAT_MODEL_WALLET.md).

## Rust API Contract

Every caller is Rust; the tree has no first-party C or C++
(`scripts/ci/check_no_first_party_c.py`). `shekyl-crypto-pq` exposes:

- per-output key derivation and the spend signer, `sign_pqc_auth_for_output`
  (`rust/shekyl-crypto-pq/src/output.rs`)
- hybrid verify, `verify_pqc_auth` (`rust/shekyl-crypto-pq/src/signature.rs`),
  which dispatches on the container `scheme_id`

Ownership rules:

- secret keys are wiped on drop (`HybridSecretKey` derives `ZeroizeOnDrop`;
  rule 35)
- verification returns a typed refusal, `PqcVerifyError`, never a fault

## Size and Bandwidth Considerations

Hybrid authorization materially increases transaction size.

Operational consequences:

- mempool pressure increases
- relay bandwidth increases
- RPC consumers must expect larger transaction payloads
- documentation and operator guidance must explicitly call this out

### v3 Privacy Boundary (Operator-Facing)

`TransactionV3` protection boundary is:

- **Protected by hybrid PQ auth**
  - per-input authorization metadata in `pqc_auths`
  - canonical payload hash over prefix + FCMP++ base + PQ auth header
  - dual verification requirement (`Ed25519 && ML-DSA-65`)
  - per-output PQC keys via hybrid KEM prevent key reuse across outputs
    (they do **not** prevent spend→output linkage, `PL-D1`)
- **Classical (zero-knowledge over the full chain)**
  - FCMP++ membership proof operates over classical elliptic curves
    (Ed25519 → Helios → Selene curve tower)
  - stealth addressing and one-time output derivation
  - the proof ranges over the full UTXO set (no ring subset selection), and
    since `PL-D3` nothing published per output is a function of the spend's
    revealed key, so that set is the spend's anonymity set
- **Binding of the PQC key to the leaf — discrete-log sound, not post-quantum**
  - the leaf commitment binds PQC ownership to the UTXO under the
    discrete-logarithm assumption the membership argument itself rests on
  - against an adversary that computes EC discrete logs, the membership
    argument, the leaf binding and the amount commitments fall together;
    the ML-DSA-65 check then authorises whichever key is presented (`PL-D2`)
  - what survives such a break is the Keccak-chained `0x07` record of the
    output's key (`PL-D3a`), usable by a transparent claim at the V4
    transition

Operationally: the FCMP++ EC membership proof is zero-knowledge over the
full chain. Since `PL-D3` the leaf's 4th scalar is the x-coordinate of a
Pedersen commitment `CM = k·G_k + r·J`, opened in-circuit to the
verifier-derived `K = k·G_k` of the revealed key — the key is bound to the
spent leaf without the published value being a function of the key
(`PL-D1` closed). `pqc_auths` provides the authorization layer, whose
post-quantum property is unforgeability of the signature under the key
presented — not binding of that key to the spent output, which is
discrete-log sound until V4 (`PL-D2`,
[`FCMP_SPEND_LINKABILITY.md`](design/FCMP_SPEND_LINKABILITY.md) §4).

### v3 Rollout Notes

- The admitted transaction version is `CURRENT_TRANSACTION_VERSION` (3), from genesis. There is no fork gate.
- Coinbase transactions have no `pqc_auths` entries (coinbase is not a v3 spend).
- Nodes, wallets, and indexers should budget for ~5.3KB extra auth material per
  user transaction (before other serialization overhead).
- RPC consumers should avoid rigid tx-size assumptions and update parser
  limits accordingly.

## V4 Roadmap

V3 (genesis) ships FCMP++ for full-chain membership proofs, hybrid PQ
spend authorization, and per-output PQC key derivation via KEM. The V4
roadmap focuses on incremental improvements to the cryptographic stack.

Shekyl uses a feature-driven upgrade policy: hard forks ship when the
feature is ready, not on a fixed calendar. See `docs/UPGRADE_POLICY.md`.

The V4 "lattice-based ring signature survey" originally planned under V4-A
through V4-D is **retired**. FCMP++ is the chosen anonymity primitive from
genesis, providing full-UTXO-set anonymity without ring subsets.

### V4-A: ML-KEM Algorithm Upgrades

Prerequisite: v3 mainnet stabilized; per-output KEM derivation confirmed
stable.

- Monitor NIST PQC standardization for ML-KEM parameter updates or
  replacement algorithms.
- Evaluate ML-KEM-1024 (NIST level 5) as a potential upgrade for
  higher-security deployments.
- Define migration path for address format changes if the encapsulation key
  size changes.
- Extend the `scheme_id` registry to accommodate upgraded KEM parameters.

### V4-B: Compact Address Format

Prerequisite: V4-A evaluation complete.

- Implement on-chain KEM key registration: users register their ML-KEM-768
  encapsulation key in a transaction, receiving a short registration index.
- Compact address format: `shekyl1:<version 0x02><classical 64B><registration_index>`
  (~120 characters total).
- Senders look up the full encapsulation key from the chain using the
  registration index.
- QR-code compatible at standard error correction levels.

### V4-C: Lattice Threshold Multisig

Prerequisite: V4-B or independent of address format work.

- Implement lattice-based composite threshold multisig (`scheme_id = 3`) per
  `docs/PQC_MULTISIG.md` V4 roadmap.
- DKG protocol implementation in Tauri wallet.
- Single compact on-chain signature regardless of M or N.
- Formal security review required before consensus activation.

### KEM Composition (Ships at Genesis)

The hybrid KEM combines:

- **Classical:** unclamped Montgomery DH over Curve25519 with the Ed25519
  view key (see §X25519 Binding to View Key and §DH Semantics)
- **Post-quantum:** `ML-KEM-768` (NIST level 3)
- **Combining rule:** `HKDF-SHA-512(ikm = X25519_ss || ML-KEM_ss, salt = "shekyl-kem-v1", info = context_bytes)`

The combined shared secret feeds into per-output PQC key derivation (see
§Per-Output PQC Key Derivation). Hybrid KEM ciphertexts
(`x25519_ct[32] || ml_kem_ct[1088]`, 1120 bytes per output) are stored
concatenated in output order in the single `tx_extra` tag `0x06` field
(`TX_EXTRA_TAG_PQC_KEM_CIPHERTEXT`).

Implementation: `rust/shekyl-crypto-pq/src/kem.rs`

> **Invariant: `m_pqc_public_key` layout**
>
> `m_pqc_public_key` is exactly **1216 bytes**, laid out as:
>
> ```
> X25519_pub[0..32] || ML-KEM-768_ek[32..1216]
> ```
>
> `X25519_pub` is **derived, never transmitted**: it is the
> Edwards→Montgomery image of the Ed25519 view public key in the classical
> address segment. The canonical assemblers are `get_account_address_from_str`
> (address decode path) and `generate_pqc_key_material` (wallet keygen path).
> Code that splits `m_pqc_public_key` at byte 32 relies on this layout;
> runtime checks enforce `size == SHEKYL_PQC_PUBLIC_KEY_BYTES (1216)` at
> every split site.
>
> On the secret side, `m_pqc_secret_key[0..32]` is identical to
> `m_view_secret_key`. The wallet enforces this at load time and refuses to
> open on mismatch.

### Amount Encryption and Commitment Masks (HKDF Only)

All amount encryption and commitment mask derivation uses HKDF exclusively.
The legacy Keccak-based derivation path (`derivation_to_scalar` for amount
keys, `ecdhHash`/`genCommitmentMask` for commitment masks) has been fully
removed from construction, scanning, and signing paths.

- **Amount encryption**: `enc_amount = k_amount XOR d2h(amount)` where
  `k_amount` is derived via HKDF (label `shekyl-output-amount-key`).
- **Commitment masks**: `z` scalar derived via HKDF (label
  `shekyl-output-mask`). Used directly by the Rust BP+ prover.
- **Construction**: `construct_output` produces `enc_amount`, commitment,
  and `z` scalar; the one transaction builder is `shekyl-tx-builder`
  (`shekyl-engine-core` drives it). The coinbase is built by
  `shekyl-block-template`, its `extra` through `shekyl-wire`'s
  `tx_extra::build_coinbase_extra`.
- **Signing**: `shekyl-tx-builder`'s `sign_transaction`
  (`rust/shekyl-tx-builder/src/sign.rs`) receives the commitment masks
  directly. All BP+ proof generation occurs in Rust.
- **Scanning**: `scan_output_recover` (`rust/shekyl-crypto-pq/src/output.rs`)
  derives all output secrets from `combined_ss` via HKDF. No Keccak fallback
  exists.

## Deferred Scope

The following are explicitly deferred:

- PQ stealth-address redesign
- lattice-based composite threshold multisig (V4; see `docs/PQC_MULTISIG.md`)
- hardware wallet support details (targeted for v1.1)

### No Longer Deferred

- **Multisig under hybrid scheme:** V3 signature-list multisig (`scheme_id = 2`)
  is specified in `docs/PQC_MULTISIG.md` and ships with HF1. This uses the
  existing `Ed25519 + ML-DSA-65` primitives with no new cryptographic
  assumptions.

## Implementation Mapping

All Phase-1 (single-signer) and Phase-2 (multisig) items are implemented. This table serves as an index into the codebase for each layer:

| # | Layer | Status | Key files |
|---|-------|--------|-----------|
| 1 | Rust hybrid sign/verify | Done | `rust/shekyl-crypto-pq/src/signature.rs` |
| 2 | Signing and verification API | Done | `rust/shekyl-crypto-pq/src/signature.rs` (`verify_pqc_auth`), `rust/shekyl-crypto-pq/src/output.rs` (`sign_pqc_auth_for_output`); every caller is Rust |
| 3 | TransactionV3 serialization | Done | `rust/shekyl-wire/src/transaction.rs` (`PqcAuth`) |
| 4 | Core verification | Done | `rust/shekyl-chain-rules/src/rules/proofs.rs` (CEN-I18); `rust/shekyl-daemon-rpc/src/submit/verifier.rs` at submit |
| 5 | Wallet construction | Done | `rust/shekyl-tx-builder/`, `rust/shekyl-engine-core/` |
| 6 | Documentation | Done | `docs/POST_QUANTUM_CRYPTOGRAPHY.md`, `docs/DOCUMENTATION_TODOS_AND_PQC.md`, `docs/CHANGELOG.md` |
| 7 | Rust multisig core (scheme_id=2) | Done | `rust/shekyl-crypto-pq/src/multisig.rs` |
| 8 | Scheme dispatch + multisig | Done | `rust/shekyl-crypto-pq/src/signature.rs` (`verify_pqc_auth` dispatches on `scheme_id`, typed `PqcVerifyError`), `rust/shekyl-crypto-pq/src/multisig.rs` |
| 9 | Consensus verification + scheme downgrade | Done | `rust/shekyl-chain-rules/src/rules/tx_inputs.rs` (key length per scheme), FCMP++ in-circuit leaf-commitment opening (`PL-D3`; see `PQC_MULTISIG.md` Attack 1) |
| 10 | Wallet multisig coordination | Rust rewrite (S2–S5) | E′ coordination lives in `rust/shekyl-multisig` + `shekyl-engine-core` |
| 11 | Fuzz testing (10 targets, 10M each) | Done | `rust/shekyl-crypto-pq/fuzz/fuzz_targets/`, `docs/PQC_TEST_VECTOR_002_MULTISIG.json` |
| 12 | FCMP++ prove/verify | Done | `rust/shekyl-fcmp/src/proof.rs` (`prove`, `verify`) |
| 13 | Curve tree store (grow/trim/root/path) | Done | `rust/shekyl-curve-tree/`, `rust/shekyl-chain-store/src/store/grow.rs`, `rust/shekyl-chain-store/src/store/pop.rs`, `rust/shekyl-chain-store/src/store/curve_reads.rs` |
| 14 | Per-output KEM derivation | Done | `rust/shekyl-crypto-pq/src/kem.rs`, `rust/shekyl-crypto-pq/src/output.rs`, `rust/shekyl-crypto-pq/src/montgomery.rs`; construction via `construct_output`, wallet scanning via `scan_output_recover` (`rust/shekyl-scanner/src/scan.rs`); X25519 derived from Ed25519 view key via Edwards→Montgomery map |
| 15 | FCMP++ verification at consensus | Done | `rust/shekyl-chain-rules/src/rules/tx_against.rs` (CEN-I15); see `docs/FCMP_PLUS_PLUS.md` |
| 16 | Per-input `pqc_auths` | Done | `rust/shekyl-wire/src/transaction.rs` (`PqcAuth`), `rust/shekyl-wire/src/transaction/signing_preimage.rs`; verified at CEN-I18, signed by `rust/shekyl-tx-builder/src/sign.rs` |
| 17 | Native Rust tx signing (`shekyl-tx-builder`) | Done | `rust/shekyl-tx-builder/` — BP+, FCMP++, PQC signing in pure Rust; `shekyl-cli` and `shekyl-wallet-rpc` sign through `shekyl-engine-core` (`rust/shekyl-engine-core/src/engine/sign_bridge.rs`) |
| 18 | Tx proof + reserve proof | Done | `rust/shekyl-proofs/` — outbound/inbound tx proofs, reserve proofs; wallet callers in `rust/shekyl-engine-core/src/engine/proofs.rs` |

Notes:
- Staking and unstaking are built by `shekyl-tx-builder` through the Engine
  (`create_transactions_2` / `construct_tx_with_tx_key` were the deleted C++
  wallet's; `wallet2` left 2026-08-19 and the C++ builder 2026-09-23).
- Claim transactions were retired with the claim-era staking specs.
- Classical Monero-style multisig (secret-splitting, `make_multisig`) is
  removed from the rebooted chain. All multisig is PQC-only via
  `scheme_id = 2` — see `docs/PQC_MULTISIG.md`.
- The FCMP++ membership proof is constructed by the coordinator for multisig;
  pqc_auths provide M-of-N authorization per input.

## Open Items

The following still need final implementation confirmation, but this document
sets the intended direction:

- exact `scheme_id` registry values beyond those already assigned
  (`1 = ed25519_ml_dsa_65`, `2 = ed25519_ml_dsa_65_multisig`,
  `3 = lattice_threshold_composite` reserved for V4)

### Resolved Items

- **Rust crate for ML-DSA-65:** `fips204` crate (`ml_dsa_65` module).
- **`CtSigningBody` layout:** `CtSig.serialize_ctsig_base` output; used in
  the signing payload alongside prefix and PQ auth header.
- **Ownership binding:** `PqcAuthentication` is attached to `TransactionV3`;
  the signed payload covers prefix + RCT base + auth header (excluding the
  signature itself). Implemented in `tx_pqc_verify.cpp`.
- **Max transaction size:** Measured at 5,389 bytes per user tx for `pqc_auths`
  (see Measured Sizes above). Operator limits documented in
  `docs/V3_ROLLOUT.md` under "Payload Limit Guidance."
- **Multisig approach:** V3 uses signature-list (`scheme_id = 2`); lattice
  threshold deferred to V4. Full specification in `docs/PQC_MULTISIG.md`.

## Acceptance Criteria For This Spec

This document is complete enough to implement against when:

- `TransactionV3` field placement is no longer ambiguous
- canonical encoding is defined
- the signed payload excludes self-reference
- verification semantics require both classical and PQ success
- the design clearly places hybrid protection in the spend/ownership layer, not
  just a detached transaction-wrapper signature
- the Rust API contract (key wiping, typed refusals) is explicit
- deferred items are clearly listed so they do not creep into phase 1
