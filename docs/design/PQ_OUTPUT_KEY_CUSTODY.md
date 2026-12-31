# Post-quantum output keys: who else can derive them

**Status:** OPEN — Round 0 **RULED by Rick, 2026-12-23** (§9); Round 1
posed 2026-12-25 (§12) and **RULED by Rick the same day**: `OKC-Q3`
(i), and the sweep's timing changed: a drawn delay or the user's choice moves such an output, and coin selection treats it like any other (§12.5); the reserve proof carries each output's opening and the inbound proof is unchanged (§12.6). `OKC-Q1`: direction (a), with the record binding the amount
and the anchor committing to two dedicated claim keys. `OKC-Q2`: yes,
and built: a transaction draws a seed, and the encapsulation no longer
takes the transaction key's scalar (§8.4), which closes `OKC-F5`.
Of (a), three of the build's slices are in code: the claim keys and the
anchor (`rust/shekyl-crypto-pq/src/claim_key.rs`, §12.2); a multisig
member's claim seed, the group anchor and the member file and descriptor
that carry them (§12.3, §12.8); and a persona slot's two pairs of claim
keys, its persona destination's and its exit keys' (§12.4). No output's
record reads an anchor yet.
The build runs in the order 1, 5, 6, 2, 3, 4 (ruled 2026-12-26): the
slices that create anchors and their formats come before the one that
moves chain bytes, so genesis and the forged chains are made again once. Both land before genesis: neither reaches an
output that already exists (`OKC-F7`).

**Ground:** every code anchor below was read at `dev` `27eca1d13c`.
Where the brief that opened this round and the code disagree, the code
wins, and §2 lists each place.

**Identifier families:** `OKC-F1…OKC-Fn` (findings) and `OKC-Q1…OKC-Qn`
(questions), registered in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md)
§2 at birth. The two prefixes were checked distinct from each other and
from every registered family (`check_index_prefix_uniqueness.py`).

**Rules invoked:** 00 (security and quantum resilience are
preconditions; every direction is judged at the V4 horizon), 21, 23, 30
and 65.

**Where it came from:** the staking service round
([`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7). The service builds the
release, so it creates the exit outputs and can derive their keys. That
case is small, because the wallet's drain moves the coins on. The
general case is every output.

---

## 1. Findings

### `OKC-F1` — an output's post-quantum key is a function of the shared secret alone

Each output's signing seeds come from one HKDF over the KEM shared
secret `combined_ss`, and from nothing else:

    prk              = HKDF-Extract("shekyl-output-derive-v1", combined_ss)
    ml_dsa_seed      = HKDF-Expand(prk, "shekyl-pqc-output"  ‖ idx, 32)
    ed25519_pqc_seed = HKDF-Expand(prk, "shekyl-pqc-ed25519" ‖ idx, 32)

(`rust/shekyl-crypto-pq/src/derivation.rs:170-182`). Both halves of the
hybrid key come from that PRK. Neither is the recipient's. The blinds on
the output's `0x07` entry, `r` and `r_h`, come from the same PRK
(`rust/shekyl-crypto-pq/src/leaf_commitment.rs:16`, `:48-50`). The
function that signs a spend's `pqc_auth` takes `combined_ss` and the
output index and needs no other secret
(`rust/shekyl-crypto-pq/src/output.rs:1204`).
Below, `output.rs`, `tx_key.rs`, `derivation.rs` and `leaf_commitment.rs`
are that crate's files.

So whoever holds an output's `combined_ss` holds its post-quantum secret
key and can open its record.

### `OKC-F2` — who holds `combined_ss`

The recipient decapsulates it. The transaction key `r` and the
recipient's public keys (the X25519 view key and the ML-KEM key, both
in the address) rebuild it without any secret of the recipient's
(`output.rs:372-415`). So every party below holds it:

| Holder | How | Anchor |
| --- | --- | --- |
| The output's creator | It drew `r` and holds the address it paid; the wallet stores `r` to re-derive the secret later | `tx_key.rs:193-202` |
| Anyone shown an outbound payment proof | The proof's wire format carries `r`. Its reader holds the payee's address, so it rebuilds the payee's output; it rebuilds the prover's change too if it knows the prover's address | `tx_key.rs:171-176`, `rust/shekyl-proofs/src/tx_proof.rs:21` |
| Everyone, for genesis outputs | The genesis transaction key is a public function of the network's name and the recipients file, and that file is published | `tx_key.rs:110-118` |
| Every member holding a multisig intent, and whoever built a multisig output | The spend's transaction key comes from the intent's seed; each member's per-output key comes from that member's shared secret, which the builder computes | `tx_key.rs:120-128`, `rust/shekyl-crypto-pq/src/multisig_output.rs:92-100`, `:257-259` |
| Whoever builds a block template | It draws the coinbase's transaction key and pays the miner's address | `rust/shekyl-chain-ingest/src/template.rs:388` |
| A holder of the view secrets | Scanning takes the X25519 view secret and the ML-KEM decapsulation key, and returns the output's ML-DSA secret key | `output.rs:1070-1170` |
| After a classical break, anyone who knows the recipient's address | `OKC-F5` | |

An emission claim is built by the persona's own holder and pays the
persona, so its creator is its recipient. Where a staking service
builds it, the service is the creator
([`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7).

### `OKC-F3` — the v3 spend is safe, because it needs the spend key

A v3 spend presents the FCMP++ proof, which shows knowledge of
`x = ho + b` for `O = x·G + y·T`. `b` is the recipient's spend key, and
no holder in `OKC-F2` has it (`output.rs:1559-1564`; the SAL rows of
[`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md)). The emission's
backing leg carries no key image and still proves knowledge of the
`(x, y~)` opening of its rerandomised output key
(`rust/shekyl-fcmp-proofs/src/sal/membership_only.rs:1-7`), so it needs
`b` as well; its second signature, under the backing output's
per-output key, is not what guards it. Bond posts, releases and emission
claims sign with a persona's own long-term keys, which come from the
seed and not from any shared secret.

No live v3 rule was found in which the per-output key alone decides who
moves funds.

### `OKC-F4` — where the per-output key alone decides, a holder of `combined_ss` can take the output

Two places, neither built:

- **`PL-D5`, the transparent claim**
  ([`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §7.5,
  RESERVED). It reveals `pk` and `r_h`, checks them against the record
  half of the `0x07` entry, and verifies a signature under `pk`. Every
  holder in `OKC-F2` can do all three.
- **A lattice-only spend rule at V4** that drops the classical half and
  keeps the per-output key as the authorisation.

In both, the recipient and every other holder of `combined_ss` have the
same power over the output. The first to act takes it.

The linkability round recorded one half of this: the creator can
recognise the spend of an output it made
([`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §13, "the
sender residual"). The theft half was written nowhere. One row came
close: `docs/FOLLOWUPS.md`'s 1-of-N multisig row says a builder "can
derive every member's per-output signing key" and names "the
sender-known-seed round in core" as its blocker. This is that round.

### `OKC-F5` — after a classical break, the transaction key is public, and with it the shared secret of every output paid to a known address

This is a separate finding with its own fix (§8.4). It is not in the
brief. **Closed by `OKC-Q2`:** the encapsulation's seed now comes from
the transaction seed's KEM root, which `r` does not yield, so the
adversary below reads `r` and stops there. What follows is the finding
as it stood in the code this round read, kept because every "after a
break, knowing the address" row in this document refers to it.

The transaction key `r` is a scalar whose public key `R = r·G` is on
chain in every transaction's `0x01` field (`tx_key.rs:6-10`, `:83-91`).
The ML-KEM encapsulation's seed is an HKDF of `r`'s bytes and of public
data only: the recipient's X25519 key, its ML-KEM key and the output
index (`derivation.rs:394-417`; `output.rs:383`, `:402-410`).

An adversary who can take discrete logarithms on Ed25519 reads `r` from
`R`. With a recipient's address it then recomputes the ML-KEM
encapsulation, the ML-KEM shared secret and `combined_ss` for any output
paid to that address, without touching ML-KEM's hardness. That gives it:

- the output's amount, and proof that the address received it, for every
  transaction already on chain (harvest now, decrypt later);
- the output's post-quantum secret key and record blind, so by `OKC-F4`
  the power to claim it.

**It can also make a live v3 spend (Rick, 2026-12-23).** Without
`OKC-Q2`'s fix, a quantum adversary who knows an address can spend any
output paid to it, through the v3 rules as they stand and with no
forged proof: `b` from the address's spend key `B`, `r` from `R`, then
`combined_ss`, `ho` and the per-output ML-DSA key. It holds everything
the owner holds. So for an address that is public, the hybrid adds no
post-quantum protection without that fix.

The address is needed, and many are public: a merchant's, an exchange's,
a donation page's, and every genesis recipient's.

[`CRYPTOGRAPHIC_INVENTORY.md`](../CRYPTOGRAPHIC_INVENTORY.md) §4 says
the scanning layer "does not fall with DL", because the key derivation
is hybrid-KEM. That holds against an adversary who does not know the
address. It does not hold against one who does.

**Whether this was weighed before.** Encapsulation was made
deterministic so that a sender could re-derive each shared secret from
the transaction key at proof time and not cache it
([`POST_QUANTUM_CRYPTOGRAPHY.md`](../POST_QUANTUM_CRYPTOGRAPHY.md)
§"Per-Output PQC Key Derivation"). No text was found that weighs `R`
being on chain against that. Searched for the derivation's label and
function name: that document, the decision log, `AUDIT_SCOPE.md`,
`PQC_MULTISIG.md` and the changelog.

### `OKC-F6` — the record binds no amount (RULED 2026-12-23: the `-v2` record binds it)

Adjacent, and raised because the same clock freezes it. A record over
`pk ‖ r_h` alone binds no amount. A hidden amount is bound on chain only by
its Pedersen commitment, which an adversary who breaks discrete log
opens to any value
([`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §4.2). The
encrypted amount is an XOR under a key from the same PRK and commits to
nothing without it.

So a transparent claim made after a break has no post-quantum binding
for how much it claims. `PL-D5`'s own design round owns the answer. It
is raised here because one answer, the amount inside the record's hash,
has to be in the record when the output is created.

**Ruled (Rick, 2026-12-23):** the record binds the amount (§5.1).
"Pedersen binding falls with DL, so without this a post-break claim can
claim any amount." Round 1 still asks whether anything else a claim
must assert is bound only classically: lock terms, the output's kind.

### `OKC-F7` — what freezes, and when

- **The record is checked by nothing live.** Consensus checks that the
  entry's point half is a canonical prime-order point and ignores the
  record half (`leaf_commitment.rs:72-77`). Only the recipient's wallet
  checks the record, at scan (`rust/shekyl-scanner/src/scan.rs:637-656`).
  So a record's content is not a consensus rule in v3. It freezes for
  each output when that output is created.
- **The address freezes at genesis** in practice: every wallet, every
  published address and the message-signing preimage carry its bytes
  (`rust/shekyl-address/src/address/mod.rs`, `CLASSICAL_SEGMENT_LEN`).

A secret only the recipient holds reaches an output through one door:
something the recipient published before the output was made. Every
output made before that exists stays as `OKC-F4` leaves it.

---

## 2. Where the brief and the code disagree

- **"The creator" is too narrow.** The brief names the output's creator.
  The code gives the same power to every holder in `OKC-F2`, and after a
  classical break to anyone who knows the address (`OKC-F5`). §3 poses
  the question over all of them.
- **"How every v3 output is derived freezes at genesis."** The address
  does. The record's content freezes per output, at creation
  (`OKC-F7`). The conclusion stands: no later change reaches an output
  that already exists.
- **`FCMP_SPEND_LINKABILITY.md` §13** is headed "What this round did not
  find". The sender residual is its second paragraph.
- **Direction (a), as briefed, meets three standing rulings.** §5.5
  names each.

---

## 3. The question — `OKC-Q1` (RULED 2026-12-23: yes, by direction (a))

Every party in `OKC-F2` can derive a v3 output's post-quantum key, and
after a classical break so can anyone who knows the recipient's address.
Once that key alone decides, at a `PL-D5` claim or under a lattice-only
rule, each of them can take the output.

**Must a v3 output carry, from its creation, something that only its
recipient can open?** Ruled yes (Rick, 2026-12-23), by direction (a).

If yes, the recipient has to publish something first, and the only
place is the address. If no, `PL-D5` and V4 must be written knowing
that a v3 output's post-quantum key proves nothing about who owns it.

---

## 4. The wargame of the design as it stands

This is also direction (c)'s wargame: accepting the residual leaves
every cell as it is here.

| Adversary | What it can do | What it gets |
| --- | --- | --- |
| A holder of `combined_ss` (`OKC-F2`), before a classical break | Recognise the spend of the output. It cannot spend: it lacks `b` (`OKC-F3`) | The privacy half, already recorded |
| The same holder, if a claim is switched on before a break | Claim the output at once | The output. A bridge before V4 hands every received output to its payer |
| The same holder, after a classical break | Claim the output, in a race with its owner; or, while the chain accepts v3 spends, read `b` from `B` and spend it live | The output, if first |
| A third party after a break, knowing the recipient's address | Without §8.4's fix: read `r` from `R`, rebuild `combined_ss` (`OKC-F5`); claim, or spend live with `b` from `B`. With it: read `r`, and nothing follows from `r` | Without the fix, every unspent output paid to that address, and its amount. With it, nothing from the claim |
| A third party after a break, not knowing the address | It cannot rebuild `combined_ss`: the encapsulation takes the recipient's public keys | Nothing from the claim. Live v3 spends are forgeable by then in any case (`PL-D2`), so the chain must already have stopped taking them |
| An observer of claims | See the claimed output and its per-output key | Which output was claimed. Not whose it was |

An owner's change and self-payments are no safer. The owner is their
creator, so no payer holds their secret, and without §8.4's fix a
third party who knows the owner's address rebuilds it after a break all
the same (`OKC-F5`).

---

## 5. Direction (a) — the record also binds an account key of the recipient's (RULED 2026-12-23: this direction)

### 5.1 The construction

- **The claim keys.** Two dedicated keys for each account, an
  ML-DSA-65 key and an SLH-DSA key, each generated from the master seed
  under its own label and scoped by network, the way the
  message-signing key is
  (`rust/shekyl-crypto-pq/src/message_signing.rs:278-308`). They are
  not the address's existing SLH-DSA key (§8.1). They belong to the
  spend tier: scanning never needs them, and no view-secret holder or
  staking service is handed them.
- **The anchor.**
  `a = frame("shekyl/claim-anchor-v1", name_id, [ml_dsa_pk, slh_dsa_pk])`,
  32 bytes, framed under the network's name (§12.2). The address
  carries `a`.
- **The record.** The creator reads `a` from the address and writes

      record = cSHAKE256("shekyl/pqc-leaf-record-v2", pk ‖ a ‖ amount ‖ r_h)

  in place of today's hash over `pk ‖ r_h`. The entry stays 64 bytes.
  A changed preimage is a new domain string (rule 30).
- **The scan.** The wallet recomputes the entry with its own `a`, as it
  recomputes it today. An entry that binds a different anchor fails the
  existing comparison, which today makes the output `UNSPENDABLE`
  (`rust/shekyl-engine-state/src/transfer.rs:198-224`). This check is
  what makes the binding sound against a creator who writes someone
  else's anchor: the wallet never counts such an output as safely
  held. It does not refuse it either: it sweeps it (§9).
- **The claim**, when V4 designs it: reveal `pk`, `r_h`, the amount and
  the claim keys; check the keys against `a` and the record against
  all of them; require a signature under `pk` and under the claim key
  or keys V4 chooses.

**Proposed strings, not registered.** The registry lists strings that
exist in code, so these enter it with the code that uses them. Round 1
pins them, the SLH-DSA parameter set and the amount's encoding in the
record.

| String | Job |
| --- | --- |
| `shekyl/claim-key-ml-dsa-65-v1` | HKDF info for the ML-DSA claim key's seed, under the master-derive salt the message-signing key uses |
| `shekyl/claim-key-slh-dsa-v1` | HKDF info for the SLH-DSA claim key's seed, same salt |
| `shekyl/claim-anchor-v1` | the anchor's frame domain, under the network's name (§12.2) |
| `shekyl/pqc-leaf-record-v2` | cSHAKE256 customization of the record over `pk ‖ a ‖ amount ‖ r_h`, replacing `-v1` |

### 5.2 Wargame

**(a) covers claims only. It does not cover a live v3 spend (Rick,
2026-12-23).** A live spend never reads the record, so the anchor
guards nothing there. After a break, an output's creator with a
discrete-log oracle reads `b` from `B` and already holds the per-output
ML-DSA key, so it can make a v3 spend of that output. (a) is sound only
together with a chain that has stopped accepting v3 spends and accepts
claims alone. V4 designs that switch (`docs/FOLLOWUPS.md`, V4).

| Adversary | What it can do | What it gets |
| --- | --- | --- |
| A holder of `combined_ss`, before a break | Recognise the spend, as today | The privacy half. (a) does not close it |
| The same holder, after a break, while the chain still accepts v3 spends | Read `b` from `B` and spend the output live | The output. (a) does not reach this; the break switch does |
| The same holder, at a claim, before or after a break | Open the record. It cannot sign under a claim key | Nothing |
| A third party after a break, knowing the address | With §8.4's fix it cannot rebuild `combined_ss` (`OKC-F5`), and it lacks the claim keys | Nothing |
| A creator who writes its own anchor into the record | Claim that output later | Nothing the recipient keeps there: the wallet saw the wrong record at scan, warned, and swept the output to one it built (§9) |
| An observer of claims | See the claim keys at each claim | Every claim by one account links to the others and to the account's address |

### 5.3 What a claim reveals and links, and when

Before any claim: nothing new. The anchor sits inside a hash under
`r_h`, so the entry tells an observer nothing. A holder of `combined_ss`
could test an anchor against the record, and it already knows whom it
paid.

At a claim: the claim keys, so all of one account's claims link, and
they link to its address. That is the linkage
[`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §7.2 rejected
for live spends, here confined to claims.

V4 can avoid it. The record is a hash commitment, so a claim can prove
"the record opens to a key I can sign under, and that key hashes to the
anchor inside it" in a post-quantum zero-knowledge proof without showing
the claim keys. Whether that proof is worth building is V4's decision.
Genesis only has to put the anchor in the record.

### 5.4 Cost and frozen formats

| Surface | Change |
| --- | --- |
| Address (rule 65) | One 32-byte field in the classical segment: 129 to 161 bytes in the payable form, 113 to 145 in the display form, about 51 more characters. No new HRP |
| Address version | A ruling: add the field in place at `0x01`, as `msg_sign_pk` was added before any deployment beyond the test estate (`address/mod.rs`, `ADDRESS_VERSION_V1`), or bump the version byte |
| Per output on the wire | None. The entry stays 64 bytes |
| Per claim | Both claim keys, and a signature under whichever V4 requires: 1,952 and 3,309 bytes for ML-DSA-65; 16,224 bytes for an SLH-DSA-192s signature |
| Live circuit and consensus rules | None. The leaf holds the entry's point half, which does not change; nothing live reads the record |
| Sender | The record takes the anchor; the output builder and its callers take one more recipient field (`rust/shekyl-tx-builder/src/outputs.rs:128-133`) |
| Outbound proof | Its verifier must check the entry against the recipient's anchor, or a payer can prove a payment the recipient's wallet refuses |
| Vectors | The leaf-commitment and scan vectors, the address vectors and the message-signing vectors, whose preimage binds the classical segment's bytes |
| Genesis | The recipients file gains the anchor, so the genesis transaction key and every genesis block change |
| Test chains | Every forged chain is forged again |

### 5.5 Every recipient kind, and the rulings (a) meets

- **Single-signature address.** §5.1 as written.
- **Multisig address.** It carries no account-level signing key
  (`rust/shekyl-address/src/multisig_address.rs:18-30`). It would carry
  one 32-byte group anchor over the members' anchors and the threshold,
  and a claim would need the threshold's worth of members' signatures.
  Round 1 writes this out (§12.3), with who generates a member's claim
  keys under dealer mode (`OKC-Q3`).
- **A persona's payment destination, and the staking service's exit
  keys.** Neither is an address
  (`rust/shekyl-crypto-pq/src/archival_p.rs:526-540`). Each gains an
  anchor from a claim key derived beside the persona's other keys. The
  staking service's handoff bundle carries the anchor, never the key.
- **Coinbase and genesis.** Paid to an address or a recipients row, so
  they follow.

The standing rulings it meets:

1. [`WALLET_MESSAGE_SIGNING.md`](WALLET_MESSAGE_SIGNING.md) records that
   "the wallet holds no wallet-level ML-DSA identity". (a) creates one,
   and a second SLH-DSA key beside the message-signing key. They sign
   nothing until a claim exists, so no live surface gains a new
   dependency.
2. [`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §7.2 rejects
   account-level keys because a reveal links the owner's spends. Under
   (a) the reveal happens only at a claim (§5.3).
3. The message-signing preimage binds the classical segment's exact
   bytes, so its vectors move with the address.

### 5.6 What the 32 bytes commit to (RULED 2026-12-23: two keys)

The anchor is a hash, so it commits to more than one key at no cost on
the wire. It commits to two: an ML-DSA-65 claim key and an SLH-DSA
claim key (§5.1). V4 chooses which must sign. That keeps a claim
possible if ML-DSA is the thing that fails. Its cost is a second
derivation with vectors, and a 16,224-byte signature at any claim that
uses the SLH-DSA-192s key.

---

## 6. Direction (b) — a lattice signature with recipient-side key derivation (REJECTED for v3)

The recipient publishes one long-term key; a sender derives a fresh
one-time public key from it that nobody can link to it; only the
recipient can compute the matching secret key. Monero's stealth
addresses do this on an elliptic curve. The question is whether any
post-quantum signature does.

**Nothing is usable at genesis.** No such scheme is standardised or in
a standards process, and ML-DSA as FIPS 204 specifies it cannot be
made into one.

Sources marked *read* were opened for this round; *snippet* means only
a search result was seen.

**Why not ML-DSA.** Three reasons, each from a paper that tried:

- The public key is rounded, and rounding does not distribute over
  addition, so a derived public key cannot be computed from a rounded
  parent (Deegan, Fitzwater, Gur, Nugent, "Lattice HD Wallets:
  Post-Quantum BIP32 Hierarchical Deterministic Wallets from Lattice
  Assumptions", IACR ePrint 2026/380, *read*: "a structural barrier
  that makes non-hardened derivation infeasible for any scheme that
  rounds its public keys"; they build only hardened derivation on
  ML-DSA).
- The secrets are bounded and uniform, which addition does not preserve
  (Alkeilani Alkadri, Das, Erwig, Faust, Krämer, Riahi, Struck,
  "Deterministic Wallets in a Quantum World", ePrint 2020/1149, *read*;
  they use qTESLA).
- Summed secrets outgrow the signing bounds (Pu, Thyagarajan, Döttling,
  Hanzlik, "Post Quantum Fuzzy Stealth Signatures and Applications",
  ePrint 2023/1148, *read*; they double three parameters).

**What is published.**

| Scheme | What it is | Proved | Standing |
| --- | --- | --- | --- |
| Spirit (Pu, Thyagarajan, Döttling, Hanzlik, ePrint 2023/1148, *read*) | Dilithium with doubled bounds and a modified Kyber. One-time key 2.08 kB, signature 2.54 kB, or 6.40 kB with its key-exposure compiler | Unforgeability and unlinkability in the random-oracle model, with the adversary supplying the one-time key. The nearest match | A research prototype. Not ML-DSA: its parameters and unrounded master key leave FIPS 204 |
| Key-blinded Dilithium, CSI-FiSh, LegRoast, Picnic (Eaton, Stebila, Stracovsky, "Post-Quantum Key-Blinding for Authentication in Anonymity Networks", Latincrypt 2021, ePrint 2021/963, *read*) | Blinding for onion-service identity keys | Unlinkability only while the identity key is unknown to the adversary, which a payer's is not | Prototypes |
| Rerandomisable keys on qTESLA (ePrint 2020/1149, *read*) | Deterministic wallets | Unforgeability for honest randomisers only | qTESLA left the NIST process |
| Raccoon-based wallet (ePrint 2026/380, *read*) | Gaussian secrets, unrounded key; key 16 kB, signature 21 kB | Honest rerandomisation only | An unaudited proof of concept; Raccoon was cut from the NIST process |
| Lattice key-insulated signatures with publicly derived keys (Liu, Liu, Nguyen, Yang, Yu, ESORICS 2020, *snippet*) | Basis delegation | Fits the setting | Theoretical; sizes in megabytes by a later paper's estimate |
| Emura's generic construction ("Key-Insulated and Privacy-Preserving Signature Scheme with Publicly Derived Public Key, Revisited", ePrint 2024/2019, *read*) | The payer makes the one-time key and encrypts it to the payee | Security against outsiders: "nobody, except the payer and the payee" | Shekyl's present design, formalised, with the payer's knowledge left in |

Hash-based signatures do not help. The paper that blinds four schemes
says "It is difficult to envision a hash-based key blinding scheme"
(ePrint 2021/963, *read*).

**Standing.** NIST's third round of additional signatures (announced
2026-05-14, *read*) has no candidate that specifies key blinding. The
IETF's key-blinding draft covers EdDSA and ECDSA only (*read*).

**Wargame, if such a scheme existed.** The sender still computes the
one-time public key, and it still derives the blind of the leaf
commitment that hides which output a revealed key belongs to.

| Adversary | What it can do | What it gets |
| --- | --- | --- |
| A holder of `combined_ss`, before a break | Recognise the spend: it knows the key the spend will reveal | The privacy half. (b) does not close it by itself; that needs the key, or the commitment's blind, to be the recipient's alone |
| The same holder, with claims on, or after a break | It cannot compute the one-time secret key | Nothing |
| A third party after a break, knowing the address | With §8.4's fix it cannot rebuild `combined_ss` (`OKC-F5`); no secret key | Nothing |
| An observer of claims | See a one-time key | Which output was claimed. No link between an owner's claims, which is (b)'s gain over (a) |

**Cost and frozen formats, on the nearest scheme's figures.** A new
signature scheme in consensus from genesis, outside FIPS 204, with
proofs in the random-oracle model only and no audited implementation.
The address carries that scheme's long-term key, in kilobytes. Each
spend carries a 2.08 kB one-time key and a 2.54 to 6.40 kB signature.
The address, the `pqc_auth` scheme, the leaf's key scalar and every
vector that pins them would freeze on it.

**Disposition: REJECTED for v3 (rule 21), by `OKC-Q1`'s ruling for (a).** *Reopening
criteria:* a signature scheme with recipient-side key derivation,
proved against a sender who chooses the one-time key, is standardised
or reaches the final round of a standards process. *Re-evaluation
shape:* the V4 transition's design round, as a replacement for the
per-output key in V4 outputs. It cannot reach a v3 output either way.

**One candidate is on shekyl-prism's research list (Rick, 2026-12-23):**
key rerandomisation for PRISM keys, in which a sender walks a random
isogeny from the recipient's curve and only a holder of the recipient's
secret can carry its key across and sign. It is not for genesis. A
later address version can make the anchor of §5.1 commit to a PRISM
key.

---

## 7. Direction (c) — accept the residual (NOT TAKEN, 2026-12-23)

`OKC-Q1` was ruled for (a). This section is what V4 and `PL-D5` would
have had to assume about every v3 output had nothing changed at
genesis, and it still describes any output created before (a) is
built:

1. **The post-quantum key proves no ownership.** Every holder in
   `OKC-F2` can open the record and sign. A third party who knows the
   recipient's address cannot, since §8.4's fix (`OKC-F5`).
2. **A claim is a race.** No rule can tell the owner from another
   holder. A window, a bond or a challenge period only moves the race:
   both sides hold the same evidence.
3. **A claim cannot be switched on before a break.** While the live
   spend still works, a claim is a second door that the payer can open
   and the spend key does not guard.
4. **Outbound proofs become dangerous to give.** Each one hands its
   reader the key of the output it proves, and of the prover's change
   if the reader knows the prover's address.
5. **Genesis outputs are claimable by anyone.**
6. **A multisig threshold does not survive.** Whoever built the output
   holds every member's per-output key.
7. **The only safe exit is the live spend, before a break.** An owner
   who does not move every output in time, through a transaction whose
   key is never disclosed, loses the race or wins it by luck. A wallet
   that has been closed for years is the one that loses.

Item 7 is the cost in the mission's terms. `PL-D3a` kept the record so
that every v3 output would have a post-quantum path at V4
([`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §6.2). Under
(c) that path is open to parties other than the owner, so it is not a
path for the owner. Commitment 1 is what (c) trades, and commitment 3
with it: the holder who cannot act in time is the one the system is
meant to outlast its team for.

`OKC-Q2`'s fix (§8.4) narrows (c): it has removed the third party who
knows an address. The holders in `OKC-F2` remain.

---

## 8. Outside the three

### 8.1 Bind the key the address already carries (REJECTED, ruled 2026-12-23)

A single-signature address already holds a post-quantum signing key
that only the recipient has: the 48-byte SLH-DSA-192s `msg_sign_pk`
(`address/mod.rs`, the module's `msg_sign_pk` section). The record could bind it, and a claim could
require its signature.

- **For:** no address bytes; a hash-based key, which does not rest on
  the lattice assumption the per-output key rests on.
- **Against:** it reverses a ratified pin, that the key is "never
  reused by any other surface"
  ([`WALLET_MESSAGE_SIGNING.md`](WALLET_MESSAGE_SIGNING.md), SM-DQ-4).
  It covers single-signature addresses only: a multisig address and a
  persona's destination carry no such key and would need a field
  anyway, so two mechanisms would exist. Each claim carries a
  16,224-byte signature. A key that signs arbitrary messages every day
  would also be the key that moves funds.

Rejected (Rick, 2026-12-23). §5.6 gets the hash-based hedge with a
dedicated key and without the reuse.

### 8.2 Prove the decapsulation at V4

The creator holds `combined_ss` and not the ML-KEM decapsulation key.
A V4 claim could require a post-quantum zero-knowledge proof that the
claimant can decapsulate the output's on-chain ciphertext. Genesis
would change nothing.

It fails on three counts. The decapsulation key is a view-tier secret,
so a view-secret holder passes. The proof covers ML-KEM decapsulation,
an HKDF and an ML-DSA key generation in a proof system nobody has
built, so every v3 output would rest on a primitive that does not
exist. And ML-KEM's binding of a shared secret to a key holds for
honestly generated keys only (Cremers, Dax, Medinger, "Keeping Up with
the KEMs", ePrint 2023/1933, *read*; Schmieg, "Unbindable Kemmy
Schmidt", ePrint 2024/523, *read*), which is not the
assumption to hang ownership on. Not taken.

### 8.3 Sweep to self

A wallet could re-send every received output to itself, so that it is
the creator. This is (c) with a habit. It costs a transaction per
receipt, it ties the timing of the sweep to the receipt, and it does
nothing for the wallet that is closed (§7, item 7). Not taken.

### 8.4 `OKC-Q2` — `OKC-F5`'s fix (RULED 2026-12-23: yes, its own pull request, landing first; BUILT)

**Should the encapsulation stop taking the transaction key's scalar?**

The encapsulation seed should come from a secret that is not the
discrete logarithm of a point on chain. A transaction would draw a
32-byte seed. The scalar `r` and the encapsulation's input keying
material would be two separately labelled HKDF outputs of it. `R = r·G`
stays on chain. A classical break then yields `r` and stops there: the
seed is behind a hash.

- The wallet stores the seed where it stores `r` today, and an outbound
  proof discloses the seed; its verifier derives `r`, checks it against
  `R`, and re-derives the encapsulations as now. Thirty-two bytes
  either way.
- A multisig spend already starts from an intent seed
  (`tx_key.rs:120-128`).
- No wire format or consensus rule changes. The KEM derivation vectors
  do.
- Like the record, it reaches only outputs created after it lands.

**Ruled (Rick, 2026-12-23).** A transaction draws a 32-byte seed; `r`
and the KEM root are separately labelled HKDF outputs of it. The wallet
stores the seed where it stores `r`. `TxKey::from_intent_seed` and the
genesis path go through the same split. The outbound proof discloses
the seed, under a new domain string so that a proof in the old format
cannot be read as one in the new; the verifier derives `r`, checks it
against `R` and re-derives as now. The KEM derivation gets new vectors.
When it lands, [`CRYPTOGRAPHIC_INVENTORY.md`](../CRYPTOGRAPHIC_INVENTORY.md)
§4's "does not fall with DL" is corrected.

**Built.** `TxKey` holds the seed
(`rust/shekyl-crypto-pq/src/tx_key.rs`): `r` is its
`shekyl/tx-seed-key-v1` output and the KEM root its
`shekyl/tx-seed-kem-root-v1` output. The genesis seed's frame is
`shekyl/genesis-tx-seed-v1` and the multisig intent's
`shekyl/multisig-intent-tx-seed-v1`. The outbound proof signs under
`shekyl-outbound-tx-proof-v2`, and its verifier refuses a seed whose
scalar does not make the transaction's `R`. The record is
[`V3_WALLET_DECISION_LOG.md`](../V3_WALLET_DECISION_LOG.md), 2026-12-23;
the inventory's §4 states the corrected claim.

---

## 9. Rulings (Rick, 2026-12-23), and what Round 1 settles

**`OKC-Q2`: yes, now, in its own pull request, landing first** (§8.4;
built).

**`OKC-Q1`: direction (a).** Two questions are decided with it:

1. **The record binds the amount:**
   `cSHAKE256("shekyl/pqc-leaf-record-v2", pk ‖ a ‖ amount ‖ r_h)`
   (`OKC-F6`).
2. **The anchor commits to two dedicated claim keys** from the master
   seed, spend tier: ML-DSA-65 and SLH-DSA (§5.6). Not the address's
   existing SLH-DSA key; §8.1 stays rejected.

**(a) covers claims only** (§5.2). After a break a v3 live spend stays
open to an output's creator, so V4 owes the switch that stops v3 spends
and takes claims alone (`docs/FOLLOWUPS.md`, V4).

**(a) does not close the privacy half.** A holder of `combined_ss`
still recognises the spend. That stays in
[`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §13. Its
reopener there names (b)'s kind of scheme, and §6's wargame shows that
such a scheme does not close it alone: the sender would still know the
key the spend reveals.

**Round 1 settles** (§12):

- the version byte, or the field added in place; the length change
  already makes an old address fail to parse (§5.4): in place (§12.1);
- the multisig group anchor (§5.5): §12.3, with `OKC-Q3`;
- the persona's and the staking service's exit anchors (§5.5): §12.4;
- the outbound proof checking the anchor (§5.4): every proof verifier
  reads the entry (§12.6, `OKC-F8`);
- the claim keys' storage, in memory and at rest: §12.8;
- whether anything else a claim must assert is bound only classically:
  lock terms, the output's kind (`OKC-F6`): §12.7, `OKC-F9`.

**An output whose record does not match is counted and swept, not
refused (Rick, 2026-12-24).** A wrong record breaks only a claim after
a break; the live v3 spend still works. So the wallet does not leave
such an output `UNSPENDABLE` (§5.3, the scan): it counts it, warns the user, and
sweeps it to an output it builds itself, whose record it then knows is
right. Round 1 writes this out: the state, the warning's words, when
the sweep runs and what it costs (§12.5). It matters first for the staking
service's release, whose exit-outputs hash covers the leaf's point and
not its record (Rick's ruling on `REO-Q3`), so a release can carry a
wrong record.

**Order:** `OKC-Q2`'s pull request; then this document's, with these
rulings; then Round 1; then the build. All before genesis.

---

## 10. Forward actions

Statements elsewhere that this round's findings touch, and whether
this document's pull request edits them. `OKC-Q2`'s pull request
corrected the inventory's "does not fall with DL".

| Where | What it says | What it owes | In this change |
| --- | --- | --- | --- |
| [`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §13 | The sender residual, privacy half only | The theft half and its reopener | Yes |
| [`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §7.5 | `PL-D5` as named | A line saying that, as named, any holder of `combined_ss` can make the claim | Yes |
| `docs/FOLLOWUPS.md`, V4 | The lattice-only spend row | A row for what V4 must assume or require of v3 outputs | Yes |
| `docs/FOLLOWUPS.md`, the 1-of-N multisig row | Blocker: "the sender-known-seed round in core" | The round's name | Yes |
| [`CRYPTOGRAPHIC_INVENTORY.md`](../CRYPTOGRAPHIC_INVENTORY.md) | The per-output key's derivation; §4's "does not fall with DL" | Who else can derive the key; the bound on §4's claim | Yes |
| [`PQC_MULTISIG.md`](../PQC_MULTISIG.md), "Posture first" | Per-output multisig signature custody | The builder holds those keys. Authentication of a presented container also depends on membership for its binding to the coin ([PL-D2](FCMP_SPEND_LINKABILITY.md), clarified 2026-12-30) | Yes |
| `rust/shekyl-genesis-tool/src/txkey.rs:40-48` | "the key cannot spend" | True of the live spend; a claim on the per-output key alone would be open to everyone | Yes |
| [`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7 | The service holds the release's transaction key | Under (a) the handoff carries the exit keys' anchor; the entry stays 64 bytes, and §7's hash covers its leaf point alone (`REO-Q3`, ruled 2026-12-24), which neither the amount nor the anchor enters | Yes |

---

## 11. What this round examined and did not find

Examined and clean: every live v3 authorisation that uses a per-output
key (the per-input `pqc_auth`, the emission's backing leg) also needs
the spend key, read at the proof's own source for both; an emission
claim's outputs are built by the persona's holder and pay the persona; bond posts, releases and emission claims sign with
seed-derived persona keys that no shared secret yields; the scan-time
check covers both halves of the entry and is tested for a tampered
record, a tampered point and an absent entry
(`rust/shekyl-scanner/src/pqc_leaf_verdict_tests.rs`); subaddresses do
not exist, so one account has one address and an anchor adds no linkage
between addresses.

Not examined in Round 0: the wallet's handling of the claim keys in
memory and at rest, which Round 1 settles (§12.8); a dealer-run
multisig's trust in its dealer, which Round 1 takes up for the claim
keys alone (`OKC-Q3`); whether `PL-D5` needs
more than the amount to be bound, which Round 1 answers (§12.7); the
literature rows marked *snippet*, which were not opened.

---

## 12. Round 1 — direction (a) written out

Posed 2026-12-25 and ruled by Rick the same day: `OKC-Q3` (i); a
multisig member's claim secret is stored as a 32-byte seed (§12.8);
the sweep waits a random delay, not the next open (§12.5); every other
decision stands as written. Every code anchor below was read at `dev`
`5b20beb197`. Round 1 adds decisions, `OKC-D1…OKC-Dn`, and two
findings.

What other work has already settled, and this round does not reopen:

- **The staking service holds no claim key.** The handoff carries the
  exit keys' anchor and the persona destination's (§12.4), never the keys
  ([`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7, the `OKC-Q1` item).
- **The release's registered hash covers the leaf point, not the
  record** (`REO-Q3`, ruled 2026-12-24;
  [`REGISTERED_EXIT_OUTPUTS.md`](REGISTERED_EXIT_OUTPUTS.md) `REO-D7`).
- **A wrong record is counted and swept, not refused** (Rick,
  2026-12-24; §9). §12.5 writes out how.
- **The exit-key scan reports a record-only mismatch and keeps the
  output spendable, and the drain moves exit outputs to the Principal**
  (#2060, open, `Scanner::scan_transaction` and
  `PendingTxEngine::build_sweep`). §12.5 builds on it.

### 12.1 `OKC-D1` — the anchor goes into the address in place, at version `0x01`

The 32-byte anchor becomes the classical segment's fifth field, after
`msg_sign_pk` and before `ek_bind_tag`, in both the payable and the
display form. The version byte stays `ADDRESS_VERSION_V1`.

- **Precedent.** `msg_sign_pk` was added in place, before any address
  was deployed beyond the pre-genesis test estate, and the multisig
  address's never-deployed draft took the same disposition
  (`rust/shekyl-address/src/address/mod.rs`, `ADDRESS_VERSION_V1`). Nothing has been
  deployed since: testnet takes a new genesis at the alpha.14 cut, and
  mainnet has none.
- **Rule 65's version byte is for a change after deployment.** A bump
  now would leave `0x01` a version no mainnet address ever carries, a
  second `SPEND_AUTH_VERSION 0x01` (rule 60).
- **An old string fails closed.** It is 32 bytes short, so it is refused
  as `AddressError::BadLength` today. The build gives that case its own
  refusal: a Bech32m-valid `0x01` string of the pre-anchor length is
  named as an address from an earlier Shekyl version, so the user is
  told to ask for a current one (rule 82), not that the address is
  damaged.
- **The display form carries it too**, because the display form is the
  account's identity: it holds every account key but the KEM key, and
  the message-signing preimage binds its exact bytes.

The multisig address's payload takes the group anchor (§12.3) in place
at `MULTISIG_ADDRESS_VERSION` `0x02`, for the same reasons.

### 12.2 `OKC-D2` — the strings, the parameter set and the encodings

Pinned here; registered with the code that uses them (rule 30).

| String | Job | Bytes |
| --- | --- | --- |
| `shekyl/claim-key-ml-dsa-65-v1` | HKDF-SHA-512 info for the account's ML-DSA-65 claim key, under the master-derive salt the message-signing key uses | 32 (`ξ`) |
| `shekyl/claim-key-slh-dsa-v1` | HKDF-SHA-512 info for the account's SLH-DSA claim key, same salt | 72 (`SK.seed ‖ SK.prf ‖ PK.seed`, one expand, as SM-R-4 rules for the message-signing key) |
| `shekyl/claim-anchor-v1` | the anchor: `frame(this domain, name_id, [ml_dsa_pk, slh_dsa_pk])`, the keys 1,952 and 48 bytes | 32 |
| `shekyl/multisig-claim-anchor-v1` | a group anchor, framed under the network's name the same way (§12.3) | 32 |
| `shekyl/pqc-leaf-record-v2` | cSHAKE256 customization of the record over `pk ‖ a ‖ amount ‖ r_h` | 32 |
| `shekyl/reserve-proof-message-v2` | the reserve proof's signed message, once each output carries its opening (§12.6); replaces `-v1` | — |
| `shekyl-archival-p-claim-ml-dsa-65-v1`, `shekyl-archival-p-claim-slh-dsa-v1` | slot labels for a persona destination's claim keys (§12.4) | 32, 72 |
| `shekyl-archival-p-exit-claim-ml-dsa-65-v1`, `shekyl-archival-p-exit-claim-slh-dsa-v1` | slot labels for the exit keys' claim keys (§12.4) | 32, 72 |

- **The anchor is framed under the network's name** (ruled 2026-12-25):
  the signing envelope's frame, the `name_id` at position 0, binding
  `name`. A V4 verifier recomputes the anchor with the network's
  `name_id`, so an anchor from one network cannot stand on another,
  whatever network its keys were derived for. It binds the name, not
  the genesis-derived id, so a regenerated genesis moves no anchor. An
  anchor that is not the name frame of its two keys can be written into a
  record but can never be claimed, since a claim's verifier recomputes the
  frame with the network's name_id.
- **The ML-DSA-65 claim key is FIPS 204's key generation from `ξ`
  itself** (`ml_dsa_65::KG::keygen_from_seed`), not the ChaCha20 stream
  over 32 seed bytes the workspace's other ML-DSA keys come from
  ([`CRYPTOGRAPHIC_INVENTORY.md`](../CRYPTOGRAPHIC_INVENTORY.md)), so any
  FIPS 204 implementation rebuilds it from its 32 bytes. NIST's ACVP
  key-generation cases hold it (`docs/test_vectors/ML_DSA_65_ACVP/`),
  as they hold the SLH-DSA key generation.
- **The SLH-DSA parameter set is SLH-DSA-SHA2-192s.** It is the one
  SLH-DSA set the workspace already carries (`fips205`, pinned exactly;
  [`CRYPTOGRAPHIC_INVENTORY.md`](../CRYPTOGRAPHIC_INVENTORY.md)), it
  matches ML-DSA-65's category 3, and its 48-byte key keeps the anchor's
  preimage small. A claim that uses it carries a 16,224-byte signature.
- **The amount is its atomic units as a little-endian `u64`, 8 bytes**,
  the width every amount field on the wire already decodes to.
- **The record's preimage is injective.** `pk` is the one field whose
  length varies by kind (a hybrid key; a multisig committed form,
  `3 + 32·n` bytes), and every field after it is fixed width, so the
  split is read from the end.
- **The archival slot labels have a 72-byte class** beside the 32- and
  64-byte ones, `SLH_LABEL_BYTES`
  (`rust/shekyl-crypto-pq/src/archival_p_label.rs`): the message-signing
  key's one-expand layout, per slot.

### 12.3 `OKC-D3` — the multisig group anchor, and `OKC-Q3` (RULED 2026-12-25: the member generates its claim keys)

    group_anchor = frame("shekyl/multisig-claim-anchor-v1", name_id,
                         [B_group, Y_group, m ‖ n, a_1 ‖ … ‖ a_n])

`a_i` is member `i`'s anchor over its own pair of claim keys, in member
order. The address payload carries `group_anchor`; the group descriptor
carries `a_1 … a_n`, which are public, so a claim can open the group
anchor. A claim reveals `a_1 … a_n` and at least `m` members' claim
keys, and carries a signature under each of those, of the kind V4
chooses. `m` and `n` are one byte each, as in the payload, framed
together as one two-byte field; the members' anchors are one field of
`32·n` bytes. Framed under the network's name, as an account's anchor
is (§12.2).

**The members' anchors are distinct.** The dealer refuses a setup in
which two members send the same anchor, and a wallet refuses a
descriptor that repeats one, as the group already refuses a repeated
member key (`MultisigReceiveError::DuplicateKeyHash`,
`rust/shekyl-crypto-pq/src/multisig_output.rs:465`;
`PqcVerifyError::DuplicateKeys`, `rust/shekyl-crypto-pq/src/multisig.rs:603`).
A repeated anchor would let one member's claim keys count twice toward
`m`. V4's claim rule refuses the same: `m` signatures under `m`
distinct anchors.

**Why `B_group` and `Y_group` are in it.** §12.7's second finding: a
multisig output's `T` part holds `y_group`, which no hash pins, so
after a break the split of `B_group + Y_group` into a `G` part and a
`T` part is not unique, and neither is the output's key image. The
group anchor pins `B_group`, and with it the key image. The payload
already carries both points, so the anchor commits to them without a
circular dependence on the fingerprint, which commits to the anchor.

**`OKC-Q3`: who generates a member's claim keys.** The ship default is
dealer mode: the dealer generates `b`, the `y_group` shares and every
member's KEM secrets, and writes each member's file except the claim
seed, which the member binds (`OKC-Q3` (i), ruled below)
([`PQC_MULTISIG.md`](../PQC_MULTISIG.md) §5.2, §6.6). A member's file is
not derived from a seed.

- **(i) The member generates its claim keys** and sends the dealer only
  its anchor `a_i`. The setup gains one message per member, before the
  dealer writes the address. The member keeps its claim keys in its
  member file, encrypted at rest as the file is, and restores them as it
  restores its share: from the file.
- **(ii) The dealer generates them**, as it generates every other key
  of the member's. No ceremony change.

The difference is what the dealer can do after V4's switch. Today the
dealer holds `b` and every KEM secret, so it can spend a group output
live. After the switch only claims move v3 outputs. Under (ii) the
dealer can still claim every output, since it holds every claim key.
Under (i) it cannot sign a single claim, and the anchor removes the
dealer's power at the switch: the one party besides the payer that
this mechanism can exclude. (ii) makes the multisig anchor guard only
against payers. Its cost is one message per member in a ceremony that
already runs out of band, and one field in the member file.

**Ruled (Rick, 2026-12-25): (i).** The member generates its claim keys
and sends the dealer only its anchor. §12.8 says how the member keeps
them.

### 12.4 `OKC-D4` — the persona's and the exit keys' anchors

Each persona slot has two anchors, each over its own pair of claim
keys, derived from the master seed under the slot labels of §12.2:

- **The persona destination's anchor**, for outputs paid to the
  persona (an emission claim's outputs). The staking service builds
  those claims from the slot's bundle, without the master seed
  ([`STAKING_SERVICE.md`](STAKING_SERVICE.md) STS-F2, STS-F4), so it cannot
  derive this anchor: the persona's payment destination
  (`PersonaDestination`) carries it, and the custody block the wallet
  hands the service holds it beside the exit destination, both public
  and sealed with the block. The wallet derives and keeps both anchors
  per slot (§12.8). The anchor's work here is to hold the service, which
  holds the persona's spend keys, off a claim.
- **The exit keys' anchor**, for the release's outputs. The exit
  destination (`ExitDestination`) carries it beside the exit keys'
  public keys, and the service holds that destination, never the claim
  keys of either ([`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7).

Neither destination is made without its anchor: the wallet's open reads
a slot's anchors from its cache, or derives them on a miss, before it
derives that slot's bundle, and the bundle and the exit keys' public
half take them from there (`derive_archival_p_keys`,
`ExitKeys::destination`).

Neither anchor is the account's, and they are not the same as each
other. A claim reveals the claim keys, so one shared pair would link the
persona to its exit outputs at a claim, and an account-level pair would
link the persona to its Principal, which
[`ARCHIVAL_FIREWALL_GATE6.md`](ARCHIVAL_FIREWALL_GATE6.md) exists to
prevent. Per slot, as every other persona key is, so a slot's anchors
link to nothing but that slot.

Both pairs are two keys, ML-DSA-65 and SLH-DSA, as `OKC-Q1` rules for
every anchor, from the account's two key generations over seeds expanded
under the slot's labels: `derive_persona_claim_public_keys` and
`derive_exit_claim_public_keys`
(`rust/shekyl-crypto-pq/src/archival_p_slot.rs`), outside the bundle the
service holds (`ArchivalPKeys`). Their vectors are
`docs/test_vectors/SLOT_CLAIM_ANCHOR_V1.json`, held independently by
`scripts/kat/claim_anchor_oracle.py`.

**Until a release pays the exit keys, its outputs bind the persona
destination's anchor** (ruled 2026-12-26). A release pays the persona's
own base today: it is assembled as every bond post is, and every
bond-post output goes to `P` (`construct_vouts_to_base`,
`rust/shekyl-engine-core/src/engine/stake_engine/helpers.rs`). Slice 2
binds the anchor of what the output pays. Whichever of the registered
exit outputs build and slice 2 lands second binds the exit anchor
([`REGISTERED_EXIT_OUTPUTS.md`](REGISTERED_EXIT_OUTPUTS.md) §3).

### 12.5 `OKC-D5` — an output whose record is wrong: counted, warned, swept

**The scan's three outcomes.** One compare, [`PqcLeafEntry::agree`]
(`rust/shekyl-crypto-pq/src/leaf_commitment.rs`), reads the published
entry's point and its record in constant time. The scanner applies it
as [`LeafPublication`] (`rust/shekyl-scanner/src/leaf_publication.rs`)
and stores [`LeafMark`] on the row. A group's receive check
(`open_multisig_entry`, `rust/shekyl-crypto-pq/src/multisig_output.rs`)
applies the same compare: another point is not the coin, another record
beside the group's point is. The transaction builder checks only the
leaf point (`rust/shekyl-tx-builder/src/sign.rs`).

| The published entry | State | Why |
| --- | --- | --- |
| Equal to the wallet's derivation | Owned | |
| Absent, or its point differs | `UNSPENDABLE` (`PqcLeafEntryAbsent`, `PqcLeafMismatch`) | No membership proof opens it |
| The point equal, the record different | Owned, and marked to be moved | The live spend works; a claim after a break would not |

One policy applies the table for every key set the wallet scans, its
own, a persona's and a slot's exit keys
(`LeafPublication::mark`), and one setter writes the row's `leaf_mark`
(`TransferDetailsExt::take_leaf`). The third row is
`LeafMark::RecordDiffers`, never folded into `PqcLeafMismatch`
(`LEDGER_BLOCK_VERSION` 20, `WALLET_LEDGER_FORMAT_VERSION` 38). An exit
row reads it from its details.
A group's check refuses another point as
`MultisigReceiveError::LeafMismatch` and returns another record as the
group's coin with `record_differs` set, which the group ledger keeps
(`GroupCoin::record_differs`, `GROUP_LEDGER_BLOCK_VERSION` 3,
`GROUP_WALLET_LEDGER_FORMAT_VERSION` 3).

**The balance counts it.** It is spendable, and it is the user's.

**When it moves** (ruled 2026-12-25). Coin selection treats it like
any other output, in a solo wallet and in a group's: a send spends it
only when it would have picked it anyway. What moves it is a sweep
after a drawn delay, not tied to the wallet's open, or the user's
choice to move it now:

- When the output becomes spendable, the wallet draws a delay uniformly
  from `0` to `W` blocks, with the unbiased draw the staking entry
  already uses (`rust/shekyl-standoff/src/draw.rs`, `bounded_uniform`),
  and records the height the delay ends at.
- **`W` is 5,040 blocks, seven days** at the 120-second target. A
  claim cannot exist before V4, so no safety bound asks for a short
  window. Seven days lets a wallet that runs all the time, such as a
  service's or a node operator's, move the output within a week, and
  puts the sweep's moment a uniformly random distance from the
  receipt. It is a wallet-side constant, not consensus.
- When the chain reaches that height and the wallet is open, it sweeps.
  If the wallet was closed at that height, it does **not** sweep at the
  open: it draws a new delay over the same window from the height it
  opens at.
- **A wallet that opens briefly.** With a new draw at each open, a
  session of `s` blocks, `s` under 5,040, sweeps with probability
  `s`/5,040. A wallet open
  for ten minutes a day, five blocks, has about one chance in a thousand
  each day, and can carry the output indefinitely. So the wallet offers
  an action that moves it now: the same sweep, at once (the CLI and GUI
  lanes own its words). The draw and the redraw stay, because a sweep
  at a moment the wallet picks, such as the open, tells a probing
  sender that moment (the wargame below); a moment the user picks is
  the user's to show.
- A sweep, drawn or chosen, takes every such output of the key set held
  at that moment, in one transaction to a new output of the same key
  set, at the standard fee tier. Past the input cap (`MAX_FCMP_INPUTS`,
  `rust/shekyl-wire/src/transaction.rs:157`) the rest go in further
  transactions at the same moment. Each persona slot and the Principal
  are separate key sets, so each sweeps its own.

**Why coin selection does not take it first.** Spending it first would
make its spend the wallet's next send, so the sender, who recognises
the spend (§13), would learn the moment of the wallet's next send, for
one small output each time. All it would save is a sweep's fee.

For exit outputs the drain to the Principal (#2060) already is that
sweep, and needs nothing more. A multisig group has no drawn height and
no automatic proposal (ruled 2026-12-25): its wallet shows the warning
and offers the action to move it now, and a member who takes it
proposes an ordinary sweep intent, which the members approve as they do
any intent. A drawn height would be drawn by each member's wallet on its
own, and each would propose its own sweep.

**What it costs.** One standard-tier transaction's fee, shared by every
output it sweeps (one fee, and an input's share for each further output). An output worth less than the fee its input adds is
not swept: it stays counted, and goes in a send when coin selection
picks it like any other.

**The warning** (rule 81; the GUI and CLI lanes own the final words):

> A payment you received was built incorrectly by its sender. It is in
> your balance, and it is safe to spend in the meantime. Your wallet
> will move it on its own within about a week if it keeps running, or
> now if you choose, so that it stays fully yours if the network's
> signature rules change. Moving it costs one network fee.

**Wargame.**

| Adversary | Does | Gets |
| --- | --- | --- |
| A sender who wants the recipient to pay fees | Sends many small outputs with wrong records | Below the fee an input adds, nothing: they are not swept. Above it, one shared fee per sweep, while every output cost the sender its own amount and fee |
| A sender who wants a claim on the output after a break | Writes its own anchor into the record | Nothing: the output is moved to one whose record the wallet built before any claim exists |
| A sender who wants to know when the wallet runs | Sends one small output with a wrong record, and watches for its spend: the sender holds the shared secret and recognises the spend ([`FCMP_SPEND_LINKABILITY.md`](FCMP_SPEND_LINKABILITY.md) §13) | Swept at the next open, it would learn when the wallet opened, again for every output it sends. With the drawn delay it learns one moment at which the wallet was running, up to seven days after the output became spendable, and never the open itself. Repeated, that samples the hours a wallet runs; a wallet that runs all the time shows nothing it does not already show. A wallet that opens briefly seldom sweeps, and shows nothing until its user moves the output, at a moment the user chose |
| The same sender, if coin selection took it first | The same probe, waiting for the next ordinary send | The moment of the wallet's next send, each time, for one small output. That is why coin selection treats it like any other output: then it goes in a send only as often as any other output does, and any sender learns when its own output is spent (§13) |
| A sender whose output the wallet never sweeps | Sends a wrong record to a wallet that runs briefly and whose user never moves it | Nothing until V4's switch. Until then no claim exists, and the output is counted and spendable like any other. At the switch it is an output whose record its recipient did not build, so the switch's own design must move such outputs before the switch takes effect (FOLLOWUPS, the V4 custody row) |
| An observer | Watches for a sweep after a receipt | A transaction from someone at a uniformly random distance from a receipt; FCMP++ hides which output it spends |

**What one combined sweep shows each sender.** Each sender recognises
only its own output among the sweep's inputs; FCMP++ hides which leaves
the others spend. So a sender learns the number of other inputs: that
the wallet held that many other outputs with wrong records, unspent
until then. Two senders who compare notes learn that both their outputs
were swept together, which says nothing they did not know: they paid
the same address, and one account has one address. A sweep is per key
set, so the Principal's and a slot's outputs never share one.

**Separate sweeps, one per sender's transaction, are not worth their
fees.** They would hide only that count. Each would cost a full
transaction's fee where a shared sweep costs one fee and an input's
share for each further output, so a sender wanting to make the wallet
pay would get one full fee for each small output it sends, at the same
price to itself. And each sweep is a separate moment at which the
wallet was running, so every sender gets its own sample instead of
sharing one.

**Not §8.3.** §8.3 rejected moving every received output: a
transaction per receipt, its timing tied to the receipt, and nothing
for a closed wallet. This moves only an output whose record is wrong,
which an honest sender never makes, and it is the only way to replace a
record the recipient cannot correct otherwise. Its timing is drawn, not
tied to the receipt or the open. The closed-wallet gap is the same: the
output moves while the wallet runs or when the user chooses, a claim
does not exist before V4, and V4's switch moves what is left.

### 12.6 `OKC-D6` — the proof verifiers read the `0x07` entry (`OKC-F8`)

**`OKC-F8`: no proof verifier reads the `0x07` entry.** The outbound
verifier re-derives each output's shared secret from the disclosed
transaction key; the inbound and reserve verifiers take `ho`, `y` and
the amount key from the proof (`ProofSecrets`,
`rust/shekyl-crypto-pq/src/output.rs:1501`), never the shared secret.
Each checks the output key, the commitment and the amount
(`rust/shekyl-proofs/src/tx_proof.rs:338`, `:580`;
`rust/shekyl-proofs/src/reserve_proof.rs:405`); `OnChainOutput` carries
no entry (`tx_proof.rs:312`). So a payer can already prove a payment
whose leaf point is wrong, an output the recipient can never spend, and
a reserve proof can count one. This is independent of the anchor.

**Decision** (ruled 2026-12-25). The outbound and reserve verifiers
take the output's `0x07` entry from the chain and recompute it, with the
anchor read from the address bytes they already take:

- **The outbound proof** needs no new field: its verifier re-derives the
  shared secret from the disclosed transaction key, and from it the
  per-output public key and both blinds.
- **The reserve proof** carries each output's opening: its per-output
  public key and the two blinds `r` and `r_h`, about 2 KB beside the
  192 bytes an output takes today. It already reveals each output's key
  image, so its verifier can already recognise the spend, and the
  opening adds no linkage. The format change takes a new version
  (`CURRENT_PROOF_VERSION` 4 in `rust/shekyl-proofs/src/reserve_proof.rs`)
  and a new message string, `shekyl/reserve-proof-message-v2` (§12.2).

For both:

- **The point differs, or the entry is absent:** the proof is refused,
  by name (a leaf-point mismatch). The output cannot be spent, so it is
  not a payment and not a reserve.
- **The point matches and the record differs:** the proof verifies, and
  says so for that output. The recipient has the money and can spend
  it; its wallet moves the output (§12.5) at one fee. A typed field
  carries this on the verified output, so a checker can tell a clean
  payment from one built wrongly without the proof being refused over
  money that arrived.

**The inbound proof is unchanged.** It shows that the payment reached
the address; it does not show that the output is spendable. To check the
entry it would have to carry the same opening, and the per-output
public key would let its verifier recognise the output's spend, which
today it cannot. The only cheat the check would close burns coins of
the prover's own or of the payer's: an output nobody can spend. The
outbound proof is the one that checks spendability.

§5.4 justified the check by "a payment the recipient's wallet refuses".
Under the sweep ruling the wallet does not refuse it, and this
decision follows that.

### 12.7 `OKC-D7` — what a claim must assert, and what is bound only classically

The test for each assertion: is it committed by a hash on chain (the
prefix or the extra, so the txid, the block, the PoW chain), or only by
a discrete-log relation?

| What a claim asserts | Bound by | After a break |
| --- | --- | --- |
| The output's lock (`unlock_time`, block height only) | The prefix | Holds |
| Its kind (coinbase, spend, bond post, emission, release) | The prefix's input kinds and the consensus records | Holds |
| Its key `pk` and the anchor | The record (hash) | Holds |
| Its amount | The record, under `-v2` (`OKC-F6`) | Holds |
| That it is unspent | The key image `x·Hp(O)` (`scan.rs:665-680`) | Holds only if `x` is pinned: **`OKC-F9`** |

**`OKC-F9`: after a break, an output's key image is only as unique as
its representation.** `O = x·G + y·T`, and the key image is
`x·Hp(O)`. With discrete logarithms, anyone can write `O` in many
`(x, y)` pairs, so an owner who spent an output live under its true `x`
could claim it again under another `x'`, whose key image is not in the
spent set. Unspentness needs something a hash pins.

- **A single-signature output is pinned already.** `ho` and `y` are
  HKDF outputs of the shared secret
  (`tx_proof.rs`'s `derive_proof_secrets`), and the record pins the
  shared secret through `pk` and `r_h`. A claim that reveals the shared
  secret fixes `ho` and `y`, so `B = O − ho·G − y·T`, `b`, `x = ho + b`
  and the key image are fixed. Persona and exit outputs have this shape.
- **A multisig output is not.**
  `O = ho·G + B_group + (y_group + y_kem)·T`
  (`rust/shekyl-crypto-pq/src/multisig_output.rs:14`): `y_group` comes
  from no hash, so the shared secret pins `ho` and `y_kem` and leaves
  `B_group + Y_group` to split freely. §12.3's group anchor pins
  `B_group`, which closes it.

**What V4 owes, recorded here so genesis does not fall short of it:** a
claim reveals the output's shared secret and `x`; the verifier
re-derives `ho`, `y`, `pk` and `r_h` from the secret, checks the record,
checks `x·G + y·T = O` with the pinned `y`, computes the key image
`x·Hp(O)` itself and refuses a claim whose key image is spent. A
multisig claim also opens the group anchor, so `x·G = ho·G + B_group`
is checked against the pinned `B_group`. Genesis needs no record field for this beyond
`OKC-Q1`'s and §12.3's. The `docs/FOLLOWUPS.md` V4 row carries it.

### 12.8 `OKC-D8` — claim keys in memory and at rest

- **At rest: no claim secret is stored**, but for one exception. Every
  claim key a wallet holds is a function of the master seed: the
  account's, and each slot's two pairs.
- **The exception: a multisig member's claim keys** (ruled 2026-12-25).
  Under `OKC-Q3` (i) the member generates them, and a member file is
  not derived from a seed. The member draws a 32-byte claim seed from
  the system's random source and stores that seed in its member file,
  not the expanded keys. The keys expand from it with the account's two
  `info` strings (§12.2) under the network's master-derive salt, the
  seed as input keying material, so a member's keys come from the same
  derivation as an account's with a different input. The file is
  encrypted at rest as every key file. **Losing the file loses the
  claim, as it loses the share**: neither comes back from a seed
  ([`PQC_MULTISIG.md`](../PQC_MULTISIG.md) §6.6).
- **v3 needs only the public keys,** for the anchors. The secret halves
  exist only inside the key generation, in `Zeroizing` buffers, on the
  key owner's thread (`OW-R5`: secret steps stay in `KeyActor`), and are
  dropped before the public keys return. `fips204`'s and `fips205`'s
  private keys wipe on drop (`fips205` checked at 0.5.0 by SM-R-4 R4-b;
  `fips204` at 0.5.2's `lib.rs`, re-checked with the build).
- **The account's anchor is re-derived at open**, beside `msg_sign_pk`
  (`rust/shekyl-crypto-pq/src/account.rs:518-525`): one more SLH-DSA-192s
  key generation, 415 ms on the floor device
  ([`WALLET_MESSAGE_SIGNING.md`](WALLET_MESSAGE_SIGNING.md), Pass 2
  addendum), and an ML-DSA-65 one of a few milliseconds, on a path the
  Argon2 KDF already dominates.
- **A slot's anchors are computed at open and cached** (ruled
  2026-12-26 and 2026-12-27). At open the wallet derives both anchors of
  every slot it watches that the cache lacks. Two sets are watched. The
  release watch is the probe window and the cursor, 33 slots in a wallet
  that has bonded none: recognising what a release paid a slot's exit
  keys means rebuilding each record over the exit anchor, the key owner
  holds no seed, and a restore can sight a bond and its release in one
  session, so each such slot's exit anchor is held with its exit keys
  from the open on (ruled 2026-12-27). The bundle set is the bonded slots
  and the lookahead, the cursor's slot and the two after it
  (`ARCHIVAL_PERSONA_LOOKAHEAD`). The wallet keeps the anchors in the
  staking block as a cache, rule 48's cache kind: recomputed when empty,
  never the only copy, since each anchor is a function of the seed. A
  slot costs two SLH-DSA-192s key generations, about 830 ms on the floor
  device (rule 176). A new wallet's first open therefore costs about
  27 s for the release watch's 33 slots, and about 830 ms more for each
  slot of the bundle set outside it; later opens cost nothing until the
  cursor moves, and then one slot. The first-open cost is accepted (Rick,
  2026-12-26 for the bundle set, 2026-12-27 for the release watch). The
  two derivations are slice 6a's; `derive_slot_claim_anchors`
  (`rust/shekyl-crypto-pq/src/archival_p_slot.rs`) pairs them, and the
  open's pass and the cache, `slot_claim_anchors`, are in
  `rust/shekyl-engine-core/src/engine/lifecycle/assemble.rs`. The cache's
  readers are the exit-key scan, the persona bundles' destinations, and,
  through them, the record of every output paid to a persona or an exit
  destination.
- **The claim keys sign nothing in v3.** When V4 designs the claim, the
  wallet derives a claim key from the seed for that signature and drops
  it, as message signing does today
  (`rust/shekyl-engine-core/src/engine/message_signing/mod.rs:240-258`).
- **No view-secret holder or staking service is handed one** (§5.1;
  [`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7).

### 12.9 `OKC-D9` — the anchor stays out of `k` and the blind

The anchor enters the record and nothing else. `k = H(hybrid_pk)`, the
blind `r` and the record blind `r_h` keep their derivations
(`rust/shekyl-crypto-pq/src/leaf_commitment.rs:7-18`), so the leaf
point `CM` does not move. That keeps the release's registered bytes
fixed (`REO-D7`), keeps every live check and the circuit unchanged
(§5.4), and lets a wallet build an output's leaf point before it knows
the amount.

### 12.10 What the build moves

| Surface | Change |
| --- | --- |
| Address and multisig address | One 32-byte field each, in place (§12.1) |
| Group descriptor, member file | The members' anchors; the member's 32-byte claim seed (§12.3, §12.8) |
| Record | `-v2`, binding the anchor and the amount (§12.2) |
| Scanner and ledger | The record-only outcome: `LeafMark` on a wallet row, `record_differs` on a group coin, with their bumps (§12.5) |
| Send path | The sweep after a drawn delay, and the user's action to move it now; coin selection unchanged (§12.5) |
| Proof verifiers | The outbound and reserve verifiers read the `0x07` entry; the reserve proof carries each output's opening, version 4 (§12.6) |
| Persona keys | Two anchors per slot, derived at open and cached by the wallet (built, slices 6a and 6b); the staking service's handoff carries both, in its slice 7 (§12.4, §12.8) |
| Vectors | Leaf commitment, scan, address, message signing, multisig address, the archival derivations |
| Genesis and every forged chain | Move again, with the recipients file's anchors (§5.4) |

### 12.11 Forward actions of Round 1

| Where | What it owes | In this change |
| --- | --- | --- |
| `docs/FOLLOWUPS.md`, V4 | A claim reveals the shared secret and `x`, and the verifier computes the key image (§12.7); the switch moves outputs whose record is wrong before it takes effect (§12.5) | Yes |
| [`PQC_MULTISIG.md`](../PQC_MULTISIG.md) §5.4, §6.6 | The member's claim seed, its anchor sent to the dealer, and the group anchor (`OKC-Q3` ruled 2026-12-25) | Done with the build's slice 5, which added the member file's fields |
| [`WALLET_MESSAGE_SIGNING.md`](WALLET_MESSAGE_SIGNING.md) | "The wallet holds no wallet-level ML-DSA identity" | Done with slice 6a: the claim keys are not an identity and sign nothing in v3 |
| [`REGISTERED_EXIT_OUTPUTS.md`](REGISTERED_EXIT_OUTPUTS.md) §3, §6; [`FOLLOWUPS.md`](../FOLLOWUPS.md) | Once a release pays the exit keys, its records bind the exit keys' anchor; until then they bind the persona destination's (§12.4) | Yes, with slice 6a |
| [`STAKING_SERVICE.md`](STAKING_SERVICE.md) §7 | The handoff carries the persona destination's anchor beside the exit keys' (§12.4) | No: the staking service's slice 7 builds the handoff and its fields; this build adds none (ruled 2026-12-26) |
