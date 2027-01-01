# Shekyl Wallet File Format v1

**Status:** in-tree spec (`rust/shekyl-crypto-pq/src/wallet_envelope.rs`
is the normative reference implementation; this document is the narrative
surface).
**Scope:** on-disk layout of `<name>.wallet.keys` + `<name>.wallet`, the
two-file envelope that replaces the Monero-lineage single-file wallet
blob. Covers byte offsets, capability modes, KDF/AEAD choices, and the
operational properties the envelope guarantees.
**Related rules:**
[30-cryptography.mdc](../.cursor/rules/30-cryptography.mdc) ·
[35-secure-memory.mdc](../.cursor/rules/35-secure-memory.mdc) ·
[36-secret-locality.mdc](../.cursor/rules/36-secret-locality.mdc) ·
[RULE_40_FFI_DISCIPLINE.md](completed/RULE_40_FFI_DISCIPLINE.md).

## 1. Design goals

1. **Split the write surface.** Seed material lives in a file that is
   written exactly twice over the wallet's life: once at creation, and
   again only if the user rotates the wrapping password. Every other
   persistent wallet mutation (refresh progress, transfers cache,
   …) lives in a second file that is overwritten
   on every auto-save. An attacker who has a write window on one file
   therefore cannot corrupt the other; a fsck/backup tool cannot destroy
   seed material while racing with a save; and cold-backup tooling can
   snapshot only `.wallet.keys` when that is all the user needs.

2. **Stance Minimum-Leak.** The AAD of every AEAD carries only what a
   reader needs *before* the password is entered: magic, format version,
   KDF parameters, and the wrap salt. Everything privacy-sensitive (even
   network and capability mode) lives inside a ciphertext. Anyone
   grepping a filesystem sees "this is some Shekyl V3 wallet file"; they
   do not see whether it is mainnet or stagenet, or which capability
   mode byte it carries.

3. **Two-level KEK for fast password rotation.** The password stretches
   to a `wrap_key` via Argon2id. `wrap_key` decrypts a random 32-byte
   `file_kek`. `file_kek` is the PRK for HKDF-derived per-region AEAD keys
   (§2.6); it does not encrypt regions directly. Password rotation
   rewrites only the wrap layer of `.wallet.keys`; region 1 ciphertext,
   region 1 Poly1305 tag, and every byte of `.wallet` are
   byte-identical. No re-encryption, no Argon2 against the new password
   on every save.

4. **Anti-swap binding across files.** The Poly1305 tag of region 1 of
   `.wallet.keys` is included as AAD when sealing `.wallet`. Opening
   `.wallet` therefore re-reads `.wallet.keys` and confirms the
   companion files belong to each other. The binding survives password
   rotation (rotation changes only the wrap layer; region 1's tag is
   stable) and survives arbitrary re-orderings of auto-saves.

5. **Capability-discriminated seed block.** The seed block is a
   self-describing tagged union with two live modes: `FULL` (`0x01`), a
   solo wallet, and `GROUP_MEMBER` (`0x04`), a group wallet. Bytes `0x02`
   and `0x03` are retired in the §2.3 discriminant table and refused by
   the parser (rule 23: the contract records the namespace so a byte
   cannot be silently re-minted; no code symbol exists for either). The
   discriminator lives inside the ciphertext (per Minimum-Leak), not in
   AAD, but is length-self-describing so a parser that refuses an
   unknown mode does not accidentally read past the end of cap_content.

## 2. `<name>.wallet.keys` layout

| Range        | Bytes | Field                   | Visibility                              |
|--------------|-------|-------------------------|-----------------------------------------|
| `[0..8)`     | 8     | `magic = "SHEKYLWT"`    | Plaintext. AAD to every AEAD in file.   |
| `[8..9)`     | 1     | `file_version = 0x02`   | Plaintext. AAD to every AEAD.           |
| `[9..10)`    | 1     | `kdf_algo = 0x01`       | Plaintext. AAD to wrap AEAD only.       |
| `[10..11)`   | 1     | `kdf_m_log2`            | Plaintext. AAD to wrap AEAD only.       |
| `[11..12)`   | 1     | `kdf_t`                 | Plaintext. AAD to wrap AEAD only.       |
| `[12..13)`   | 1     | `kdf_p`                 | Plaintext. AAD to wrap AEAD only.       |
| `[13..29)`   | 16    | `wrap_salt`             | Plaintext. AAD to wrap AEAD only.       |
| `[29..30)`   | 1     | `wrap_count = 0x01`     | Plaintext.                              |
| `[30..54)`   | 24    | `wrap_nonce`            | Plaintext.                              |
| `[54..102)`  | 48    | `wrap_ct \|\| wrap_tag` | 32 B ciphertext of `file_kek` + 16 B tag. |
| `[102..126)` | 24    | `region1_nonce`         | Plaintext.                              |
| `[126..N-16)`| var   | `region1_ct`            | Ciphertext under `wrap_key_region_1`.   |
| `[N-16..N)`  | 16    | `region1_tag`           | Poly1305 tag. `seed_block_tag` value.   |

AEAD for all ciphertexts is XChaCha20-Poly1305 (192-bit nonce).
KDF is Argon2id; V3.0 defaults are `m_log2 = 0x10` (64 MiB), `t = 3`,
`p = 1` per OWASP 2024 memory-constrained profile. `wrap_count` is a
forward-looking reserved byte; V3.0 enforces `wrap_count == 1`.

### 2.1 `wrap_key` and `file_kek`

```
wrap_key  = Argon2id(password, wrap_salt, m=2^kdf_m_log2 KiB, t=kdf_t, p=kdf_p)
            → 32 B
wrap_ct   = XChaCha20-Poly1305(key = wrap_key,
                               nonce = wrap_nonce,
                               aad = bytes[0..29),
                               plaintext = file_kek_32)
file_kek  = 32 B random, generated fresh at wallet creation and never
            regenerated for the life of the wallet (unless the wallet is
            reseeded).
```

Password rotation generates a fresh `wrap_salt` and `wrap_nonce`,
re-derives `wrap_key` under the new password and new salt, and
re-encrypts the unchanged `file_kek` under that new wrap. Region 1 is
untouched.

### 2.2 Region 1 plaintext layout

Region 1 is the seed block; its plaintext is a self-describing tagged
union:

| Offset in region 1 | Bytes | Field                      |
|--------------------|-------|----------------------------|
| `[0..1)`           | 1     | `mode_byte`                |
| `[1..2)`           | 1     | `network` (the network's code) |
| `[2..67)`          | 65    | `expected_classical_address` |
| `[67..69)`         | 2     | `cap_content_len` (u16 LE) |
| `[69..69+L)`       | L     | `cap_content`              |
| `[69+L..77+L)`     | 8     | `creation_timestamp` (u64 LE) |
| `[77+L..81+L)`     | 4     | `restore_height_hint` (u32 LE) |

The plaintext is `81 + L` bytes.

`expected_classical_address` is, for a `FULL` wallet, the canonical
65-byte classical address (`version(1) || spend_pk(32) || view_pk(32)`).
For a `GROUP_MEMBER` wallet it is the group binding
`address_version(1) || b_group(32) || address_fingerprint(32)`, computed
from the group address payload (`group_wallet_binding`); the fingerprint
commits to the whole address and its network. A loader that successfully
decrypts region 1 compares this field against the value it would derive
from `cap_content` under the declared `network`; a mismatch is refused.
`restore_height_hint` is the block height at wallet creation; the lost
`.wallet` recovery path uses it as the rescan floor.

Region 1 ciphertext is `XChaCha20-Poly1305(key = wrap_key_region_1, nonce =
region1_nonce, aad = bytes[0..9), plaintext = region-1-plaintext)` (see §2.6).
Only `magic || file_version` is AAD-bound here: the wrap-layer fields
(`kdf_*`, `wrap_salt`, `wrap_*`) are *not* AAD to region 1, because we
want password rotation to be a wrap-layer-only rewrite. If those fields
were AAD-bound to region 1, rotation would require re-encrypting region
1.

### 2.3 Capability modes

| `mode_byte` | Status                    | `cap_content` layout                        | `cap_content_len` |
|-------------|---------------------------|---------------------------------------------|-------------------|
| `0x01`      | `FULL` — a solo wallet    | `seed[32]`                                  | 32                |
| `0x02`      | RETIRED — never reuse     | parser refuses with `UnknownCapabilityMode` | —                 |
| `0x03`      | RETIRED — never reuse     | parser refuses with `UnknownCapabilityMode` | —                 |
| `0x04`      | `GROUP_MEMBER` — a group wallet (R-30) | the member file (`PQC_MULTISIG.md` §6.6) | the exact length of a layout Shekyl has written, for a group of 2 to 5 |
| other       | unknown                   | parser refuses with `UnknownCapabilityMode` | —                 |

**FULL** is a solo wallet: its 32-byte
seed, the one secret its 24 words spell, from which the entire Shekyl
key tree (`spend_sk`, `view_sk`, `ml_kem_dk`) is derived under the
network's name (`rust/shekyl-crypto-pq/src/account.rs`;
[FCMP_PLUS_PLUS.md](FCMP_PLUS_PLUS.md) "Wallet Restore from Seed"). Every
wallet open re-runs the derivation; no derived key is stored.

**GROUP_MEMBER** is a group wallet: one member's member file. The envelope
admits it only at `group_member_content_len_for(layout, n)` for a layout
Shekyl has written and a group size `n` from 2 to 5. The current layout's
length is `group_member_content_len(n)`. An earlier layout's length is
admitted so the member-file decoder can refuse that version by name. Any
other length is `CapContentLenMismatch`, at seal and at open. This
document's format version covers the envelope only. The file is
the wallet's backup, and a group wallet has no recovery words. It is its
own wallet and its own handle (`GroupWalletFile`): a solo open refuses this
byte by name (`GroupWalletKeysFile`), the group open refuses any other
(`NotAGroupWalletKeysFile`), and neither reads the other's content. Its
`.wallet` holds a group ledger under payload kind `0x05`, and
`.wallet.multisig` its ceremony records under `0x04`.

**Retired bytes carry no layout.** `0x02` (formerly a view-only layout;
capability REJECTED per the decision log, 2026-09-07) and `0x03`
(formerly a hardware-offload layout; capability DEFERRED per
`docs/FOLLOWUPS.md` — the future layout will be designed against a real
device, not inherited from a guess) are retired and must never be
reassigned a different meaning: a pre-genesis file bearing either byte
was written by a build that no longer exists, and reusing the byte
would make such a file silently parse as something else. This table is
the contract entry that protects the namespace (rule
`23-disposition-visibility`); no code constant, enum variant, or layout
for `0x02` or `0x03` exists anywhere in the tree, and the parser refuses
both with the same generic
`UnknownCapabilityMode` error that any unknown byte gets — a refusal
that names no specific future arm.

### 2.4 Argon2id defaults

OWASP Password Storage Cheat Sheet (2024 revision), memory-constrained
profile:

- `m_log2 = 0x10` → 2^16 KiB = 64 MiB
- `t = 0x03`
- `p = 0x01`

These produce ≈1 s derivation on a 2024-era laptop. The pinned-vector
profile clamps `m_log2 = 0x08` (256 KiB) so the test suite runs in
seconds; the fixtures explicitly flag this relaxation as fixture-only.

### 2.5 Capability decode posture

The `(mode_byte, cap_content_len, cap_content)` triple inside region 1
is read in this order, with each step refusing in a typed way rather
than falling back:

1. **Successful AEAD.** Region 1's Poly1305 tag verifies against
   `wrap_key_region_1` and the `[magic || file_version]` AAD. Any byte tamper
   on the AAD, the ciphertext, or the tag surfaces as
   `InvalidPasswordOrCorrupt` — deliberately indistinguishable from a
   wrong-password guess so the decryption path cannot be used as an
   oracle.
2. **`mode_byte` is decoded first.** Before a single byte of
   `cap_content` is interpreted, the mode byte is checked against the
   §2.3 table. Only `0x01` (`FULL`) and `0x04` (`GROUP_MEMBER`) pass;
   every other byte — retired or unknown — fails with the same generic
   `UnknownCapabilityMode` error. No refusal names a specific future
   arm, and no other decoder runs on a byte it was not handed.
3. **`cap_content_len` is validated against the declared mode.**
   `validate_cap_content` enforces FULL: `cap_len == 32` exactly, and
   GROUP_MEMBER: `cap_len` is the exact length of a layout Shekyl has
   written, for a group size `n` from 2 to 5 (no trailing bytes, no
   truncation, no length that is merely between two layouts). The seal runs
   the same check, so no file is written that open would refuse. Any
   mismatch fails with
   `CapContentLenMismatch { mode, len }`, the typed equivalent of the
   audit plan's "CapabilityPayloadMismatch" refusal. No
   capability-shape fallback runs on a length-check failure.
4. **Per-capability interpretation happens above the envelope.** The
   `OpenedKeysFile` produced by `open_keys_file` hands `cap_content`
   out as opaque bytes tagged with `capability_mode`. The caller (for
   `FULL` the key-tree rederivation in `shekyl-account`, for `GROUP_MEMBER`
   `MemberFile::from_bytes` in the engine's group wallet) owns the
   mode-specific parse. That parse runs against bytes whose `(mode, len)` pair is
   already known to be consistent with the declared capability — it
   does not re-check the mode, because the envelope has already refused
   every `(mode, len)` shape that is not a member of the closed set
   above.

**Review rule.** Any code path in this layer that uses `read_to_end`,
`take_while`, or similar unbounded patterns against `cap_content` —
or that silently truncates/pads a mode's content region — is a
deviation from this posture and must be called out in review. The
length check is the authoritative gate; no decoder is permitted to
"tolerate" trailing bytes or short content, because tolerating them
reopens the very attack shape the length check was written to
close.

The adversarial corpus in
`rust/shekyl-engine-file/tests/adversarial_corpus.rs` locks this
posture in at the integration layer: every `(mode, len)` shape
outside the closed set is expected to surface a typed refusal, not a
fallback.

### 2.6 Region wrap key derivation

Each AEAD-encrypted region uses a 32-byte wrap key derived from `file_kek`
via HKDF-SHA-256 in **expand-only** mode with `file_kek` as the PRK
(`HKDF-Expand`; no Extract step; no salt). Implementations MUST NOT use
extract-then-expand with a separate salt. The `info` strings are
domain-separated with a version suffix. The region labels' suffix follows
`file_version`: format `0x02` uses `-v2`, and a later format bump mints new
labels again; a region info string is never reused across file formats.

**`file_kek` provenance (normative).** `file_kek` MUST be generated from a
cryptographically secure random source at wallet creation (see §2.1). It MUST
NOT be derived from the user's password, seed phrase, or any other
reproducible input. Two wallets sharing a `file_kek` value collapse the security
properties of per-region HKDF labels.

**Normative info labels** (byte-exact; authoritative for implementations):

| Label | Bytes | Used in |
|-------|-------|---------|
| `shekyl-region1-aead-v2` | 22 | Region 1 only — label-only, no `\|\| addr` |
| `shekyl-region2-aead-v2` | 22 | Region 2 — concatenated with `addr` below |

Let `addr` be the 65-byte `expected_classical_address` inside region 1 plaintext
(§2.2; for a group wallet, the group binding). Region 1 uses **label-only** HKDF so open can derive the decrypt key
before reading `addr` from ciphertext (Minimum-Leak: `addr` is not duplicated
outside region 1). Region 2 reads `addr` from decrypted region 1
before deriving its key.

```
wrap_key_region_1 = HKDF-Expand(
    prk  = file_kek,
    info = b"shekyl-region1-aead-v2",
    L    = 32,
)

wrap_key_region_2 = HKDF-Expand(
    prk  = file_kek,
    info = b"shekyl-region2-aead-v2" || addr,
    L    = 32,
)
```

**Rationale.** Region 1 (spend authority) and region 2 (ledger cache) have
different threat tiers. Sharing `file_kek` as the AEAD key for both collapses
their blast radii in memory-disclosure scenarios that AEAD AAD does not address:
AAD prevents ciphertext swapping between regions; it does not prevent decryption
when the attacker holds the key. Per-region HKDF labels deliver load-bearing
separation; address binding on region 1 was redundant under CSPRNG-random
per-wallet `file_kek` and is omitted so bootstrap ordering stays clean.
Region 2 retains `\|\| addr` binding. Steady-state session code may
cache `wrap_key_region_2` and keys derived from `file_kek` under their own
domain before it is wiped, while zeroizing `file_kek` and
`wrap_key_region_1` after open. Today that is one key: a staking wallet's
body-store key (`shekyl_p_store::derive_store_key`, cSHAKE256 customization
`shekyl/p-store-aead-v1`), held by the body store for its serving data.

**Pre-genesis note.** On-disk **layout** is unchanged; **ciphertext** produced
under a pre-amendment implementation that keyed region AEAD with raw `file_kek`
does not decrypt under this prescription. Regenerate wallets and the pinned
format vectors; no migration code. Design record:
[`docs/design/WALLET_FILE_FORMAT_V1_HKDF_REGION_DERIVATION.md`](design/WALLET_FILE_FORMAT_V1_HKDF_REGION_DERIVATION.md).

## 3. `<name>.wallet` layout

| Range       | Bytes | Field                 | Visibility          |
|-------------|-------|-----------------------|---------------------|
| `[0..8)`    | 8     | `magic = "SHEKYLWS"`  | Plaintext. AAD.     |
| `[8..9)`    | 1     | `state_version = 0x01`| Plaintext. AAD.     |
| `[9..33)`   | 24    | `region2_nonce`       | Plaintext.          |
| `[33..M-16)`| var   | `region2_ct`          | Ciphertext under `wrap_key_region_2`. |
| `[M-16..M)` | 16    | `region2_tag`         | Poly1305 tag.       |

```
region2_aad = bytes[0..9)                             // "SHEKYLWS" || 0x01
            || seed_block_tag                          // 16 B Poly1305 tag of
                                                      //   region 1 of .wallet.keys
region2_ct  = XChaCha20-Poly1305(key = wrap_key_region_2,
                                 nonce = region2_nonce,
                                 aad = region2_aad,
                                 plaintext = state-serialization-bytes)
```

(`wrap_key_region_2` from §2.6; `addr` taken from decrypted region 1.)

`seed_block_tag` is not stored inside `.wallet`; it is recovered from
`.wallet.keys` at open time. A mismatch (someone swapped
companion-file pairings) fails with `StateSeedBlockMismatch`.

The state plaintext is opaque to the envelope layer. V3.0 consumes it as
UTF-8 JSON per the existing `wallet2` state schema, but the envelope
imposes no constraint on the contents.

### 3.1 `<name>.wallet.txkeys` layout

The keys of the transactions the wallet sent, written only by its key
actor (Rick, 2026-12-29; `rust/shekyl-engine-file/src/tx_key_store.rs`,
`rust/shekyl-crypto-pq/src/tx_key_store.rs`). The ledger holds no key
(`TX_META_BLOCK_VERSION` 4). The file is born at the wallet's first send, or extended when one of
this wallet is already there.

| Range         | Bytes | Field                   | Visibility |
|---------------|-------|-------------------------|------------|
| `[0..8)`      | 8     | `magic = "SHEKYLTK"`    | Plaintext. AAD. |
| `[8..9)`      | 1     | `file_version = 0x01`   | Plaintext. AAD. |
| `[9..33)`     | 24    | `header_nonce`          | Plaintext. |
| `[33..49)`    | 16    | `header_tag`            | Poly1305 over an empty plaintext under the seal key. |

Then one record per send, 107 bytes each:

| Bytes | Field            | Visibility |
|-------|------------------|------------|
| 2     | `body_len`, u16 LE, 105 | Plaintext. |
| 1     | `record_version = 0x01` | Plaintext. AAD. |
| 32    | `lookup_tag`     | cSHAKE256 of the lookup key and the txid. |
| 24    | `nonce`          | Drawn per record from the system's random source. |
| 48    | `sealed`         | The 32-byte key and its Poly1305 tag. AAD: `magic ‖ txid ‖ record_version`. |

**Keys.** The seal key and the lookup key are derived once a session from
the wallet's 64-byte master seed and its network (`SaltForKey`, domains
`shekyl/tx-key-store-seal-key-v1` and `shekyl/tx-key-store-lookup-key-v1`,
`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv`), and move into the key actor.
Vectors: `docs/test_vectors/TX_KEY_STORE_V1.json`.

**Binding.** The seal key is the file's only binding to its wallet: no
keys-file tag is in the header or in a record. A file sealed under
another seed or network fails its header. A wallet restored from its seed
opens its old file and proves its old sends, with no send record.

**Writing.** One record and one data sync per send, before the send's
record in the ledger and before its bytes leave; a write that fails or is
not confirmed ends the send with nothing sent. The record is appended at
the length last confirmed, and only when the file is still that length and
its header still verifies; otherwise the file is left untouched. A file
that appears where the session had none is extended when its header
verifies and left untouched when it does not. The file never drops a
record and is never rewritten whole. A retried send writes its key again;
a proof opens the first record for its txid that opens. On the floor device (a
Raspberry Pi 4, ext4 on its SD card, a release build, 2026-12-30;
`a_send_s_key_write_on_this_machine`, three runs of 200 writes) a key
write takes a median of 7.8 to 8.0 ms, at most 16.4 ms at the 99th
percentile and 33.2 ms at the most.

**Reading (rule 44).** The header is verified first; the record count is
bounded by the file's length before the walk. A file that can be read and
not written still opens. A short last record, one without its length, or
one of version 0 is a torn write: dropped at open when the file can be
written, and left in place when it cannot, with reads stopping before it.
A last record of an unknown version, and any bad record before the last,
is a typed refusal. A proof walks the file for its tag, opens the key,
checks it makes the transaction's public key, and drops it; no key is
resident. On the same device, opening a file of 100,201 records takes 17 to
23 ms and a proof's walk to its last record 18 to 19 ms, so the store
keeps no index (Rick, 2026-12-29: none unless measured to need one).

**Missing or damaged.** No file while the ledger holds sends: the wallet
opens, its status says `missing` once, and a proof answers
`PROOF_TX_KEYS_UNAVAILABLE` `missing`. The next send that leaves a file,
record or not, moves the status to `present`. A file that does not open:
the wallet opens, its status says `damaged`, and it sends nothing until the
file opens. A file that can be read and not written is `present`: proofs
read it, and a send that cannot append it is a save code.

**At create.** A `.txkeys` already under the new wallet's name is kept if
its header verifies under the new wallet's seal key (a restore). Otherwise
the create is refused (`-29002`, `data.file` `tx-keys`); the file is never
deleted or renamed.

**Producers.** Every transaction key the wallet makes, and where it is
kept:

| Producer | Key | Kept |
|---|---|---|
| The wallet's own send (`engine/sign_bridge.rs`, `BuiltSpend::hedged`) | `TxKey::hedged`, under the wallet's hedge key | Here, sealed under the sending wallet's master seed and network. Every wallet is full (rule 23), so every wallet that sends seals under its own seed. |
| A multisig intent (`shekyl-crypto-pq/src/multisig_intent.rs`) | `TxKey::from_intent_seed` | Not stored: rebuilt from the group's intent seed. |
| A persona's release (`engine/bond_watch.rs`) | `TxKey::from_release_seed` | Not stored: rebuilt from the persona's release seed. |
| A persona's claim, drain or bond post (`engine/stake_engine/helpers.rs`, `BuiltSpend::hedged`) | `TxKey::hedged`, under the persona's hedge key | Not stored: the stake engine proves no payment with it. |
| Genesis (`shekyl-genesis-tool/src/txkey.rs`) | `TxKey::from_genesis_seed` | The daemon's, not a wallet's. |
| The node's coinbase template (`shekyl-chain-ingest/src/template.rs`) | `TxKey::random`, the only production caller | The daemon's, not a wallet's: it holds no hedge key. |

## 4. Operational properties

### 4.1 Write-once seed file

`.wallet.keys` is written at wallet creation and on password rotation
only. The reference implementation asserts this in DEBUG builds by
hashing the file bytes on load and refusing any save path that is not
explicitly a rotation or a restore. The asymmetry matters because auto-
save runs with the wallet unlocked; a bug that wrote seed bytes on every
save would give an attacker with an ephemeral write window many chances
to substitute seed material.

### 4.2 Password rotation

```
inputs : old_password, new_password, old_bytes [, new_kdf]
output : new_bytes such that
           new_bytes[OFF_REGION1_NONCE..] == old_bytes[OFF_REGION1_NONCE..]
           new_bytes[OFF_WRAP_SALT..OFF_WRAP_COUNT] != old_bytes[OFF_WRAP_SALT..OFF_WRAP_COUNT]
           new_bytes[OFF_WRAP_NONCE..OFF_WRAP_CT]   != old_bytes[OFF_WRAP_NONCE..OFF_WRAP_CT]
           open_keys_file(new_password, new_bytes)   = open_keys_file(old_password, old_bytes)
           open_keys_file(old_password, new_bytes)   = InvalidPasswordOrCorrupt
```

A fresh `wrap_salt` and `wrap_nonce` on rotation is defense-in-depth
against an attacker who may have precomputed any wrap brute-force work
against the old values.

### 4.3 Auto-save

```
inputs : password, current .wallet.keys bytes, new state plaintext
output : new .wallet bytes with a fresh region2_nonce
guarantees : .wallet.keys bytes on disk are untouched by auto-save
             region2_nonce changes on every call, even with identical plaintext
```

Each auto-save re-runs the Argon2id wrap derivation. The design accepts
this per-save latency in exchange for the invariant that `file_kek` is
transient at open: derived from the password, used to HKDF the region wrap
keys (§2.6) and, for a staking wallet, the body-store key, then zeroized.
Steady-state auto-save
may cache `wrap_key_region_2` (not `file_kek`, not `wrap_key_region_1`) for
the unlocked session; see
[`docs/design/WALLET_FILE_FORMAT_V1_HKDF_REGION_DERIVATION.md`](design/WALLET_FILE_FORMAT_V1_HKDF_REGION_DERIVATION.md)
§4.3. No cached password.

### 4.4 Wallet creation ordering

```
1. tmp_write(.wallet.keys.tmp, keys_bytes) ; fsync file ; rename to .wallet.keys ; fsync parent dir
2. tmp_write(.wallet.tmp,      state_bytes); fsync file ; rename to .wallet      ; fsync parent dir
```

A crash between step 1 and step 2 leaves a `.wallet.keys` alone on
disk. The next open finds the lost-`.wallet` case below and triggers a
full rescan from `restore_height_hint`.

### 4.5 Lost `.wallet`, `.wallet.keys` intact

```
open_keys_file(password, .wallet.keys)       = Ok(opened)
open_state_file(password, .wallet.keys, ..)  = NotFound or cannot-open
action : log "state cache missing or unreadable; rebuilding from chain
              (restore_height_hint=X)"
         clear in-memory state containers
         set refresh_from_block_height = opened.restore_height_hint
         proceed with normal refresh loop
```

### 4.6 Lost `.wallet.keys`

The wallet is dead. `.wallet` alone is undecryptable: `file_kek` only
lives wrapped inside `.wallet.keys`. The user restores from the
wallet's 24 seed words, on every network. V3 does not attempt silent
recovery.

### 4.7 Pre-v1 refusal

V3 refuses every file that does not begin with `SHEKYLWT`. There is no
silent migration from Monero-lineage keys-file formats. The refusal
surfaces as `BadMagic` with a message pointing at the seed-word restore
flow.

A `SHEKYLWT` file of any format other than this build's is refused by its
`file_version` before any decryption: a newer one as
`FormatVersionTooNew`, an older one (format `0x01`, which stored a
derived 64-byte master seed and a seed-format byte) as
`FormatVersionRetired`. Neither is reinterpreted. An older wallet's
backup does not bring it back either: a 64-character seed is refused,
and 24 recovery words derive other keys under the current derivation
(`NETWORK_IDENTITY.md` NI-R7), so they open a different, empty wallet.
The refusal says so and tells the user to create a new wallet.

## 5. Error taxonomy

Opaque to userspace; the Rust callers (`shekyl-engine-file` and above)
map each to a specific message. The numeric codes date from the deleted
C-ABI surface (§7); they are retained as a contract so a code is never
reused with a different meaning:

| Rust variant                 | Code | Message surface |
|------------------------------|------|-----------------|
| `TooShort`                   | 1    | "wallet file truncated" |
| `BadMagic`                   | 2    | "not a Shekyl V3 wallet file — please restore from seed" |
| `FormatVersionTooNew`        | 3    | "wallet file written by a newer Shekyl; please upgrade" |
| `FormatVersionRetired`       | 13   | "wallet file format predates this build and cannot be opened. Its backup will not bring it back … Create a new wallet." |
| `UnsupportedKdfAlgo`         | 4    | "unknown KDF algorithm id" |
| `KdfParamsOutOfRange`        | 5    | "KDF parameters out of policy range" |
| `UnsupportedWrapCount`       | 6    | "unexpected wrap-key count" |
| `CapContentLenMismatch`      | 7    | "capability content length does not match mode" |
| `UnknownCapabilityMode`      | 8    | "unknown capability mode" |
| — RETIRED, never reuse —     | 9    | was `RequiresMultisigSupport`; variant deleted with the non-`FULL` capability arms (rule 23); the code stays retired, and a group wallet's `0x04` is a live mode |
| `InvalidPasswordOrCorrupt`   | 10   | "wrong password, or wallet file corrupt" |
| `StateSeedBlockMismatch`     | 11   | "this .wallet does not belong to the .wallet.keys next to it" |
| `Internal`                   | 12   | "internal wallet-file error" |

Wrong-password and tamper paths both return `InvalidPasswordOrCorrupt`
so the error code cannot be used as an oracle.

## 6. Threat model annotations (per field)

**`magic`, `file_version` (plaintext AAD).** These are the minimum a
parser needs to decide whether the file is "ours" and which code path
to run. Hiding them would mean brute-force-trying every decryption
strategy for every possible file in `~`; that is a regression.

**`kdf_*` parameters and `wrap_salt` (plaintext AAD to wrap).** The
parser must know these *before* the password is entered to derive
`wrap_key`. They leak nothing a filesystem-observing attacker couldn't
compute from timing, so we expose them directly.

**`wrap_nonce` (plaintext).** Opaque bytes. Per-rotation fresh; no
cross-file reuse.

**`wrap_ct` (ciphertext of `file_kek`).** Opaque. An offline
password-cracking attacker must do `#candidates × Argon2id(params)`
work, then `XChaCha20-Poly1305-Verify` per candidate, to confirm a
guess. Choose `m_log2` and `t` to make that cost multiplicative
expensive against feasible adversaries.

**`region1_nonce`, `region1_ct`, `region1_tag`.** Opaque under
`wrap_key_region_1` (§2.6). Region 1's plaintext includes the `mode_byte`
and `network` — deliberately hidden from filesystem scans so "is this a
stagenet wallet?" is not answerable without the password.

**`expected_classical_address` (inside region 1).** Loader uses this
both for sanity (derivation agrees) and for UX (displayable before any
derivation work). Being inside region 1 means an attacker who does not
have the password cannot query what address this wallet holds.

**`state_tag_of_seed_block` (AAD to region 2).** Binds `.wallet` to a
specific `.wallet.keys`. Not stored anywhere in `.wallet`; recovered at
open time from `.wallet.keys`'s last 16 bytes.

## 7. Reference implementation

- [`rust/shekyl-crypto-pq/src/wallet_envelope.rs`](../rust/shekyl-crypto-pq/src/wallet_envelope.rs)
  — the normative envelope module. `seal_keys_file`, `inspect_keys_file`,
  `open_keys_file`, `rewrap_keys_file_password`, `seal_state_file`,
  `open_state_file`.
- **There is no longer a C-ABI surface for this format.**
  `rust/shekyl-ffi/src/wallet_envelope_ffi.rs` and the wallet section of
  `src/shekyl/shekyl_ffi.h` existed so `wallet2.cpp` could open and seal
  these files; both were deleted at Phase 5 (2026-08-19) with the C++
  wallet stack. The format is now consumed only from Rust, through
  `shekyl-engine-file`, which takes `shekyl-crypto-pq` directly. A future
  C consumer would need a new surface designed for it — the deleted one
  should not be resurrected from git history without re-deciding its
  shape.
- [`docs/test_vectors/WALLET_FILE_FORMAT_V1/`](test_vectors/WALLET_FILE_FORMAT_V1/)
  — self-pinned (tier-3) format vectors per `50-testing.mdc`'s
  vector-oracle taxonomy — drift tripwires, not KATs: two sealed blobs
  (`full.hex`, `state_for_full.hex`) plus a `manifest.json` describing
  the inputs that produced each blob. Regeneration is gated on a
  decision-log citation (`SHEKYL_PINNED_REGEN_DECISION`). The
  regenerator runs Argon2id at `m_log2 = 0x08` (256 KiB) so the
  `cargo test` cycle stays fast; production wallets always use the
  defaults in §2.4. The §2.6 wrap-key derivation carries a true KAT
  (independent tier-2 oracle: raw HMAC per RFC 5869 against the spec's
  byte-exact labels) in `wallet_envelope.rs`.
