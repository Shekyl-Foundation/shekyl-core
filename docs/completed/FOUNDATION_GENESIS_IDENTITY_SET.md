# Foundation genesis identity set — consensus block

**Status: RETIRED 2026-12-09 (Rick).** Do not implement from this record.

**REJECTED 2026-12-09 (Rick): the genesis identity set.** It was a genesis
list of Foundation persona keys, three active and nine reserve, that alone
made a `CompleteTree` holder count toward `durability_count`, with reserve
slots for key rotation. It was a carve-out for named identities, designed
before `CompleteTree` was built. No code ever implemented it. The decision
is [`V3_WALLET_DECISION_LOG.md`](../V3_WALLET_DECISION_LOG.md) (2026-12-09).
Reopen only if `durability_count` comes to drive something an attacker could
profit from; a bonded `CompleteTree` record would then need a cost that
scales with that profit.

**What replaced it.** Genesis enumerates no archiver identity. Any bonded,
good-standing `CompleteTree` record covers every shard. A persona is
replaced by a new `CompleteTree` bond under a new persona and a release of
the old one. There is no genesis reserve list and no cross-authorizing
master. What genesis pays the seed nodes — how many, how much, which
addresses — lives only in [`GENESIS_ALLOCATIONS.md`](../GENESIS_ALLOCATIONS.md)
and is not restated here.

The normative schema (`foundation_archival_identities`), the activation
table, the consumer matrix, and the identity-table workbook this file used
to carry are deleted. A retired file that still contained them was a second
copy of the rejected rules.

Rules that still hold, each in the document that owns it:

| Rule | Home |
|---|---|
| A `CompleteTree` slash takes the whole balance and demotes the record | [`ARCHIVAL_BOND_GATE4.md`](../design/ARCHIVAL_BOND_GATE4.md) §4.2 |
| One nominal floor bond per `CompleteTree` persona | [`ARCHIVAL_BOND_GATE4.md`](../design/ARCHIVAL_BOND_GATE4.md) §8.1 |
| `holdings_kind` is `ShardSetCompact` or `CompleteTree` | [`ARCHIVAL_BOND_GATE4.md`](../design/ARCHIVAL_BOND_GATE4.md) §3.4.1 |
| The 0.75 SKL sim-to-chain mapping | [`ARCHIVAL_BOND_SIZING.md`](../design/ARCHIVAL_BOND_SIZING.md) §10 |
| `HybridPublicKey` canonical bytes (1996) | `shekyl-crypto-pq`, `HybridPublicKey::to_canonical_bytes` |
| Seed nodes, durability credit, rotation | [`V3_STAKER_ARCHIVAL.md`](../V3_STAKER_ARCHIVAL.md) §*Foundation seed nodes* |
