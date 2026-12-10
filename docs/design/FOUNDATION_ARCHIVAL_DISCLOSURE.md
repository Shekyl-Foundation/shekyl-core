# Foundation archival disclosure — draft for legal review

**Status:** DRAFT — not legal advice. For counsel review before genesis.
**Audience:** Shekyl Foundation, integrators, exchanges, institutional partners,
regulators (as applicable).

**Spec anchor:** `docs/V3_STAKER_ARCHIVAL.md` §*Service promise — genesis-pinned
commitments*.

**Public narrative:** `docs/PUBLIC_NARRATIVE_FAQ.md` §*Archival service promise*.

---

## 1. Purpose

This document states, in disclosure-oriented language, what the protocol
**commits to** regarding long-term chain archival, what role the **Shekyl
Foundation** and its seed nodes play, and what is **not** promised. It exists because:

1. **Durability security includes a disclosed foundation layer** — not hidden
   centralization discovered post-launch.
2. **Genesis funding of the seed nodes' archival bonds is an allocation**,
   recorded only in `GENESIS_ALLOCATIONS.md`. This disclosure does not restate
   the amount, the number of nodes, or the addresses. Genesis enumerates no
   privileged archiver identity: the identity set once planned here was
   REJECTED on 2026-12-09.
3. **User-facing materials must not overclaim** trustlessness or instantaneous
   availability where the spec does not support them.

Counsel should review before genesis: jurisdiction-specific duties, securities
communications, exchange listing representations, and data-retention /
availability statements to users.

---

## 2. Summary for counsel (one page)

| Topic | Disclosure |
|---|---|
| **User promise** | Permanent retention of **every complete transaction for all of chain history** (the archival good, `PDM-Q6`; the proof tree is on every node and is not at risk); best-effort retrieval latency (no real-time bound). See §3.0. |
| **Foundation role** | The Foundation's seed nodes post ordinary `CompleteTree` bonds and operate **complete** replicas of the archival good (every shard, `CompleteTree`) at public endpoints; auditable via challenges (per transaction, against the fingerprints every node keeps) and third-party fetch tests. Genesis funding for those bonds is recorded only in `GENESIS_ALLOCATIONS.md`. |
| **Economics** | Foundation archivers **do not participate in market archival reward** (no slice, not in scarcity denominator). Not a profit-extraction path via protocol rewards. |
| **Bonds** | **Nominal uniform retention bond** per seed node's persona (`ARCHIVAL_BOND_FLOOR` × 1, standard slash path — not zero, not per-shard economic skin). |
| **Permanence** | The Foundation holds **no protocol privilege**: any `CompleteTree` bond counts the same. Nothing sunsets because nothing is privileged. Decentralization = market redundancy **above** floor. |
| **Rotation** | A seed node rotates by posting a new `CompleteTree` bond under a new persona and releasing the old one — the path any archiver uses; no reserve slots, no authorization chain. |
| **Risk if market thins** | Decentralization failure (more foundation reliance), **not** silent data loss — if monitoring and floor operations are maintained. |
| **What we do not claim** | CDN-style availability; unbounded trustlessness; "no entity can affect your history." |

---

## 3. Protocol commitments (substantive)

### 3.0 Archival data scope (gates all retention language)

Three distinct things — do not conflate in user-facing copy. Authoritative
text: `docs/V3_STAKER_ARCHIVAL.md` §*Archival data scope*, which cites the owner,
`ARCHIVAL_PRUNED_DAEMON_MODE.md` (`PDM-Q6`, `PDM-Q9`, `PDM-Q-F32`).

| Thing | What it is | Who holds it |
|---|---|---|
| **Wallet-minimum** | Your scanned outputs + frontier (every syncing wallet) | User / wallet local; not the foundation |
| **Skeleton** | Block headers, the membership-proof tree, every transaction's fingerprint (txid hash rows) | **Every node, forever** — not archival; nobody is paid to hold it, no challenge tests it |
| **Archival good** | Every transaction's complete body plus its PQ authenticators, in consecutive shards; **challenges verify this per transaction** against the fingerprints | Market archivers hold their bonded shards; the foundation holds **all shards** (`CompleteTree`) |

**Counsel / marketing pin:** "Complete archive" means **every transaction body
for all of chain history**, not curve-tree structure (every node has that).
**Permanent retention** promises the archival good. **"Your transaction
history won't disappear"** requires the good retrievable for rescan plus wallet
persistence after scan — **not** satisfied by the proof tree alone.

### 3.1 Permanent retention (hard)

The protocol design targets **no deletion** of the archival good — every
complete transaction body — required for wallet rescan, audit, and dispute
backstop. (FCMP++ proving does not depend on archival: the proof tree is
complete on every node.)

### 3.2 Best-effort retrieval latency (soft)

Historical user retrieval is **not** guaranteed within a bound. Anonymizing
transport and firewalled archivers imply variable latency. L16 analysis supports
**not** marketing instantaneous or three-nines **availability** for user queries.

**Draft user-facing line:** *"Data is retained permanently; retrieval time is
best-effort and not guaranteed."*

### 3.3 Foundation complete-tree floor

Each Foundation seed node posts a `CompleteTree` bond (genesis funding, if the allocation contract records any, is §5) and maintains
**complete** copies of the archival good (every shard) across **diverse providers/jurisdictions**
(operational choice). The public durability anchor is this **managed multi-replica
archive** (many-nines operational target), not anonymous-market statistics alone.

### 3.4 Market layer (additive)

Independent stakers may archive shards and earn scarcity-priced retention rewards.
Their holdings increase **`durability_count`** and decentralization margin but are
**not** the sole basis of the public durability promise.

### 3.5 Replication counts (implementation discipline)

- **`market_R`:** derived ledger count for **`Market`** archivers with
  `ShardSetCompact` holdings — **`CompleteTree`** / foundation excluded by
  membership ([`ARCHIVAL_CONSENSUS_STATE.md`](ARCHIVAL_CONSENSUS_STATE.md) §3.3).
- **`durability_count`:** includes **bonded-and-good-standing** holders; genesis
  **`CompleteTree`** slots count for all shards; drops on slash → release until
  re-bond.
- **Reachability ("up now"):** not a consensus count; sim-only metric. Production
  uses discovery + try-list + public seeds.

---

## 4. Foundation economics and accountability

### 4.1 Excluded from reward formula

Foundation archivers:

- Do **not** receive market archival reward (`CompleteTree` excluded from `Market`
  / `market_R` path).
- Do **not** enter `Σwork` servo inputs.
- **Do** participate in retention challenges on the archival good (public pass/fail).

**Draft disclosure line:** *"Foundation archival nodes are not paid from the
staker archival reward pool; they are a separately operated durability floor."*

### 4.2 Bonds and slash

Foundation seed nodes have **no reward claim path**; reputational failure on a
public challenge is the binding deterrent.

Each seed node's persona posts **one nominal bond** at
**`ARCHIVAL_BOND_FLOOR`**. A failed challenge **slashes the whole bond**,
demotes the record, and **removes it from `durability_count`** until the seed
node bonds again under a new persona — the same code path as every
`CompleteTree` holder; **no** skip-slash branch. Fractional per-shard slash on
`CompleteTree` is rejected (no-op slash).

Wire: `docs/design/ARCHIVAL_BOND_GATE4.md` §3.4.1, §4.2 and §8.1.

### 4.3 No protocol privilege, so nothing to sunset

The protocol grants the Foundation nothing another `CompleteTree` bond does not
get. **Decentralization** is measured as market redundancy beyond the floor,
not foundation withdrawal.

---

## 5. Genesis funding and key lifecycle

### 5.1 Genesis enumerates no identity; funding is the allocation contract

Genesis lists no archiver identity. Each seed node posts an ordinary
`CompleteTree` bond from its first blocks: every daemon discards a shard's
bodies two epochs after the shard closes, and a holder that bonds later cannot
serve what it never held. What genesis pays for those bonds — how many nodes,
how much, which addresses — lives only in `GENESIS_ALLOCATIONS.md` (and the
transparency commitment in `GENESIS_TRANSPARENCY.md` §5). This disclosure does
not restate it. As of this rejection the allocation contract records no
Foundation allocation; that row changes in the allocation's own change, and a
figure copied here would be a second home. The protocol grants the
Foundation nothing another `CompleteTree` bond does not get. **The genesis
identity set planned earlier (a genesis list of Foundation persona keys that
alone earned durability credit) was REJECTED on 2026-12-09**; the
`CompleteTree` bond on chain is the listing.

**Counsel flag:** a genesis allocation to the Foundation, even one earmarked
for archival bonds, is a representation about the distribution. Review it
against the "no foundation allocation" language earlier materials used.

### 5.2 Rotation

A seed node rotates its persona the way any archiver does: a new
`CompleteTree` bond under a new persona, then a release of the old one. A
compromised persona fails its challenges, is slashed and demoted, and stays
observable on chain. There are no reserve slots and no master keys.

---

## 6. Operational and monitoring obligations (non-protocol but disclosure-relevant)

The design avoids **silent** transition to foundation-as-sole-copy:

- **`durability_count` vs `market_R`** should be observable (dashboards, RPC,
  audit tools) so "market carrying durable coverage" vs "foundation alone" is
  visible — L13 "loud not silent" applied to durability.

Foundation operators should publish:

- Each seed node's current persona (its `CompleteTree` bond on chain).
- Endpoint locations for complete-tree fetch (public by design).
- Challenge pass/fail history (on-chain + operational status page optional).

---

## 7. Terminal subsidy framing (for partner economics)

Post–fee-era terminal subsidy is framed as funding **decentralization margin**
(market redundancy above foundation floor), **not** as the durability survival
mechanism. Foundation complete-tree cost is operational (bounded seed count),
not emission-gated durability.

**Draft line:** *"Tail emission buys distributed redundancy; it does not pay
for the foundation to exist — the foundation archive is a disclosed design
choice."*

---

## 8. Representations to avoid

Do **not** state or imply:

- "Fully trustless archival with no privileged operator."
- "Three-nines" or "instant" historical fetch availability globally.
- "Eventual retrieval within [X hours]" unless counsel approves a specific bound.
- Market `D*=0.999` or similar as **user-facing** permanent-loss rate.
- Foundation archivers earn competitive archival yield from the protocol.
- **"The proof tree is on every node" = nothing is at risk** — transaction
  bodies are what archival retains, and they are what rescan needs.
- Curve-tree / proof state alone satisfies full wallet history recovery.

Do state:

- Auditable foundation complete archive + market redundancy trajectory.
- Permanent retention; best-effort latency.
- The Foundation's seed nodes are funded in genesis and post ordinary `CompleteTree` bonds; challenge-tested.

---

## 9. Cross-references

| Document | Role |
|---|---|
| `docs/V3_STAKER_ARCHIVAL.md` §*Service promise* | Authoritative technical commitments |
| `docs/PUBLIC_NARRATIVE_FAQ.md` | User/partner FAQ |
| `docs/FOLLOWUPS.md` | Legal review tracking item |
| `shekyl-dev/docs/SEED_NODE_DEPLOYMENT.md` | Operational deployment (downstream) |

---

## 10. Counsel checklist (pre-genesis)

- [ ] User-facing site/FAQ aligned with §3.0 data scope (complete transaction bodies, not tree-only).
- [ ] User-facing site/FAQ aligned with §3.1–§3.2 (no latency guarantee; permanent retention).
- [ ] Exchange/partner DD pack includes §2 summary and the seed nodes' genesis funding.
- [ ] Securities / marketing review of "foundation-as-feature" framing.
- [ ] Data-retention / availability representations in ToS match soft latency pin.
- [ ] Incident communications plan if foundation challenge failures or market thinning.
- [ ] Jurisdiction-specific privacy / financial promotions review (if applicable).
