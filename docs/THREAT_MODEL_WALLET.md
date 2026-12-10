# Wallet privacy threat model (V3.0)

> **Last updated:** 2026-11-28  
> **Status:** Round 4 propagation (FA-9). Genesis wire is closed — this doc
> explains settled decisions; it does not reopen consensus.

## Purpose and scope

This document is the **user-, auditor-, and reviewer-facing** adjunct to the
subaddress design round ([`docs/design/SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md)).
It records what Shekyl's wallet privacy claims are, what they are not, and how
**pit-of-success** (user-behavior) surfaces differ from **adversary** surfaces.

**Authoritative wire and crypto specs:**

- [`docs/POST_QUANTUM_CRYPTOGRAPHY.md`](POST_QUANTUM_CRYPTOGRAPHY.md) — hybrid
  KEM, output derivation, cooperative attribution foundation pin (FA-10)
- [`docs/completed/FA-6_CLOSEOUT.md`](completed/FA-6_CLOSEOUT.md) — T6 account-path
  closure at genesis; §10.1 classical pre-filter waiver rejected
- [`docs/design/SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md) §5.7.8
  — reusable-address UX constraints (FA-4, closed via FA-7)

**Out of scope here:** consensus rule changes, RCT byte layout (FA-11), engine
implementation, GUI string copy (Phase 4b per
[`WALLET_REWRITE_PLAN.md`](design/WALLET_REWRITE_PLAN.md)).

---

## Priority hierarchy (what binds by default)

Per [`00-mission.mdc`](../.cursor/rules/00-mission.mdc), Priority 2 (*privacy is
the product*) is read as **pit of success**, not "no behavior-dependent guarantees
anywhere":

> The **casual path must be the private path.** Deanonymizing yourself must
> require **deliberate work**, not casual accident.

**True by default (market honestly):**

- Your receive address is **private against the chain** no matter how carelessly
  you reuse it (per-output `ho`, hybrid KEM gating — R2-F1).
- Passive chain observers cannot link your receipts from address reuse alone.

**Deliberate, not casual (disclose when relevant):**

- Keeping separate parts of your life unlinkable **from each other** (counterparty
  collusion, T2) is **deliberate opsec** — seed-derived multi-account is P3, not
  a V3.0 default guarantee (§4.6 pin in SUBADDRESS).

**Priority 1 still binds adversary surfaces.** User-behavior framing does not
relax T6/T7 (§4.7).

---

## Pit of success vs adversary (do not conflate)

| Class | Example | Pit-of-success applies? | Track |
|-------|---------|-------------------------|-------|
| User-behavior | T2 collusion (you handed both addresses) | Yes → deliberate, not mandatory | T2 **optional** (P3 accounts) |
| User-behavior | Network hygiene, amount/timing | Educate; not a platform mandate | Out of this doc |
| **Adversary** | **T6** view-tag clustering (quantum + your address) | **No** — diligent user still clustered pre-FA-6 | **Closed** on account path (FA-6 genesis) |
| **Adversary** | **T7** leaked address / phishing | **No** — publication + harvest are adversary-driven | **R2-F9 pinned**; this doc |

**Forbidden anti-pattern:** "We can't stop a careless user" → "we can't stop a
determined attacker, so why try." T6 and T2 stay on **separate pins**.

**UX (FA-4, closed):** Reusable primary address is the safe default. Do not
import Bitcoin-style rotation nudges — see
[`SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md) §5.7.8.

---

## Adversary surface index

Tracks that **do not** close when End-state 5 ships (pit-of-success governs
user-behavior only):

| ID | Surface | V3.0 disposition | Detail |
|----|---------|------------------|--------|
| **T6** | Quantum observer + off-chain address → view-tag receive clustering | **Closed on account-output path** at genesis (FA-6 PQ-keyed `view_tag_prefilter`) | Multisig outputs carry no per-member hints (`0x09` retired): a group scans its one `0x06` ciphertext with the same PQ-keyed `view_tag_prefilter` ([`PQC_MULTISIG.md`](PQC_MULTISIG.md) §8.1) |
| **T7** | Leaked receive address — phishing, dust, substitution, liveness | **R2-F9 pinned** | Dust **receive/spend oracle closed** (FCMP++); substitution + T6 harvest + app-layer probes **named** below |
| **T8** | Another user, process or VM sharing the wallet's CPU, timing it without reading its files or memory (`CA-2`, `CA-7`, `CA-8`) | **`CA-2` fixed in the release after 3.1.0-alpha.12, open in alpha.12 and earlier; `CA-7` fixed in the release after alpha.12 (#1609, #1625; closed 2026-12-09), open in alpha.12 and earlier, the branch gate holding the spend path in the CLI, the wallet RPC and the GUI wallet (the GUI's added 2026-12-10); `CA-8` open: reviewed and ruled, six findings with owners and close criteria, the fix constant-rate ownership work** | The prover's field arithmetic on some x86_64 processors (`CA-2`), the spent output's position in the curve tree (`CA-7`), whether sync's work follows which outputs are ours (`CA-8`); local only, not remote. Named below |

### T6 after FA-6

- **Account path:** `view_tag` is derived from `ml_kem_ss` after ML-KEM decap
  (`derive_view_tag_prefilter`). A quantum adversary who recovers only classical
  view material from the address cannot replay view-tag clustering on archived
  chain data for account outputs.
- **§10.1 waiver rejected:** Classical X25519 pre-filter was measured **slower**
  than FA-6 on Pi 4 and laptop — no privacy-for-speed trade to accept
  (`FA-6_CLOSEOUT.md` §3).
- **Phishing is the concrete harvest step:** Collecting a public receive address
  today enables **future** quantum recovery of view secret from `V = a·G`, then
  view-tag replay on archived chain — **without** breaking the wallet today.
  Framing: *phishing + patience deanonymizes receive history post-quantum*.

### T7 — address-knowledge / phishing (R2-F9)

**Passive chain adversary with only `(B, V, x25519_pk, ml_kem_ek)` gets nothing
on-chain** — no view secret, no decap, no output detection, no amounts.

**Ranked threats** (address leak is not harmless, but dust is not a tracker):

| Rank | Threat | V3.0 disposition |
|------|--------|------------------|
| 1 | **Address substitution** (QR/URI/email swap) | Publication-channel authenticity; signed publication, OOB verify for high-value |
| 2 | **Post-quantum harvest (T6)** | Mitigated on account path (FA-6); phishing remains harvest step |
| 3 | **Dust spam / DoS** | Wallet dust threshold; not deanonymization |
| 4 | **Liveness oracle** (auto-POST on receipt) | Passive receipt: detect locally, emit nothing by default |
| 5 | **Label injection** (5-T) | Treat decrypted labels as **untrusted** at UI/export boundaries |

**Dust disposition:** Eve who sends dust learns only *"this output is mine."*
She cannot see your other receives or detect when you spend the dust (FCMP++ has
no rings; key image needs spend secret). **Leaked address + dust is not a
receive- or spend-tracking oracle** classically.

**Victim playbook (summary):**

| Compromise | Classical on-chain risk | Remediation |
|------------|-------------------------|-------------|
| Address published | Third-party payments not visible; spam/dust possible | No key rotation for address-only leak; stop using hostile context |
| View key / wallet file stolen | Full receive history | New seed, new wallet, sweep |
| Spend key / seed stolen | Full loss | New seed immediately |
| Separate identity from untrusted counterparty | T2 off-chain compare | P3 multi-account or separate wallet file — not address rotation |

Full pin: [`SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md) §5.7.12.

### T8 — timing on the wallet's machine (`CA-2`, `CA-7`, `CA-8`)

**Who T8 covers (Rick, 2026-12-03).** T8 covers another user, process or virtual machine that
shares the CPU and can time the wallet, but cannot read its files or memory. A live attacker
running as the same user or as root is out of scope: it can read the wallet's memory and files
directly. The OS boundary and process hardening raise its cost; nothing in the wallet can stop
it. The wallet's data at rest (a copied disk, a backup) is protected by sealing the store, which
lands before genesis. Until it lands, the wallet's capture table (`captured_chunks`, the curve
tree rows its spends are assembled from) is plaintext on disk
([`FOLLOWUPS.md`](FOLLOWUPS.md), the sealed-persistence row). Side-channel engineering is scoped
to T8's attacker: a defence that only stops an observer of the wallet's file pages or memory is
not built.

On some x86_64 processors, the FCMP++ prover's field arithmetic takes time that depends on
the values it works on.

- **Who can see it:** T8's attacker, with a fine-grained clock, on the machine that builds the
  transaction. It is not observable over the network. Verification works on public data only.
- **What it affects:** the proof built when you spend. The timing relates to the values the
  proof hides.
- **The cause:** the field's carry masks are written to run in constant time, but on x86_64 the
  compiler turned them back into branches where they were inlined into loops. The fix makes
  the masks opaque to the compiler, through a value barrier, so they stay branch-free in every
  release binary. No affected branch has been found in Arm (aarch64) builds; the gate checks
  them on every release.
- **In 3.1.0-alpha.12 and earlier:** build transactions on a machine whose CPU you do not share
  with software you do not trust.
- **Status:** fixed in the release after alpha.12. The finding, the fix and its measurements:
  [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §2.2 (`CA-2`).

**The spent output's position (`CA-7`).** The same observer could also learn where in the curve
tree the output you spend sits, on any processor: the prover's check that the output is in its
leaf chunk stopped at that output, the wallet's check of its own path stopped at each layer's
child, its lookup of the output among its own stopped there too, and every chunk was processed
at its stored width, which is narrower at the tree's newest edge. Together these could name the output a spend spends. The fix compares every member,
finds the output among the wallet's own without stopping, processes every chunk at its full
width, reads each layer from both of its sources and selects one in constant time, and runs the wallet's check of its own path only
after a spend's proof fails to verify. The wallet never asks a daemon for its path, so none of
this crosses the network. On the floor device the wallet's store reads still followed the
position at that fix: which rows it read while it built a spend, and whether each was found.
The storage fix (#1625) holds every captured chunk and the newest leaf chunk in memory and reads
all of them on every spend, carries the path at the circuit's full width from the wallet's
assembly to the prover, and deletes a spent output's captured chunks once the spend is past the
tree's rollback margin, keeping any chunk an output still held needs. The held chunks take
about 4.5 KB of memory per output the wallet holds. Registered timing sessions on the floor
device and the x86 host read flat at the storage fix, and `CA-7` closed on 2026-12-09.
- **Status:** fixed in the release after alpha.12, open in alpha.12 and earlier. The shipped-binary
  branch gate holds the spend path's code in every release binary that contains it: the CLI, the
  wallet RPC and the GUI wallet. The GUI wallet's was outside the gate until an outside review of
  2026-12-10 found it. The finding, the fixes and their measurements:
  [`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §7 (`CA-7`).

**Whether an output is ours, while the wallet syncs (`CA-8`).** Open. Syncing does CPU work that
depends on which outputs belong to the wallet, so T8's attacker could time which blocks pay it:
- the scan does extra work for an output it recognises as the wallet's, in the block that pays it;
- the curve tree's writes for the wallet's outputs land at heights those outputs decide;
- the staking persona's scan does extra work for an output it discovers;
- work that grows with the wallet's holdings changes in the block that paid.
- on one Tiger Lake laptop (`CA-4`'s gap), ML-KEM decapsulation is slower for an output that is not the wallet's, so there the decapsulation every output gets follows ownership.

The fix (Rick, 2026-12-08) is constant-rate ownership work. The scan only queues a recognised
output, and every block runs the same fixed number of work slots, each doing the full owned-output
work on a queued output or on random inputs. The writes and the published state go out on the same
cadence in a fixed shape. It closes when wallets with different holdings, run over the same blocks
(an empty queue, a backlog, catching up, a restart, a reorg), cannot be told apart by their timing
through the last write and the published state (Rick, 2026-12-10). Until it lands, a wallet whose
CPU is shared with software you do not trust can be timed into revealing which blocks pay it. Findings, owners and close criteria:
[`CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md) §8 (`CA-8a` to `CA-8f`).

---

## Cooperative attribution (pointer)

Every output carries mandatory `enc_label` + `label_tag` on wire (5-T-substrate).
Sentinel-only wallets are consensus-valid at launch; meaningful payment-request
tags and reconcile UX ship behind a **product flag**. Wire details and foundation
pin: [`POST_QUANTUM_CRYPTOGRAPHY.md`](POST_QUANTUM_CRYPTOGRAPHY.md) §Cooperative
attribution foundation pin (FA-10).

---

## Reversion clauses

This doc **does not** reopen genesis wire. Reopen only per named criteria in
[`SUBADDRESS_UNDER_PQC.md`](design/SUBADDRESS_UNDER_PQC.md) §7 and
[`FA-6_CLOSEOUT.md`](completed/FA-6_CLOSEOUT.md) §7:

| Topic | Reopen when |
|-------|-------------|
| T2 mandatory scope | Mission text amended to elevate counterparty collusion to Priority-2 default |
| FA-6 ship at genesis | Coordinated HF to revert tag derivation (not planned) |
| §10.1 T6 waiver | Pi matched-bench shows FA-6 slower than classical **and** signed waiver per FA-6 §10.1 |
