// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The store-wide layout version (`DAEMON_REDB_STORE.md` §11.1(a)).
//!
//! One constant for the whole store, not one per table: §11.1(b) makes
//! *any* stored-byte change a bump — a table added, removed or re-keyed,
//! or a value codec moved — and there is no migration ladder to make
//! finer granularity useful. **Newer refuses; older refuses too**; the
//! answer to a mismatch is a rebuild from the block corpus (§11), never a
//! migrator.
//!
//! This is the constant the schema-snapshot workflow pairs every
//! `rust/shekyl-chain-store/schemas/*.snap` against. A `.snap` that moves
//! without the declaration line below moving in the same PR fails CI.

use super::{Canonical, CodecError};

/// The layout this binary reads and writes.
///
/// **Bump when any stored byte changes** (§11.1(b)). History:
///
/// - `1` — DRS-E1 increment 2: the `properties` header cells
///   (`schema_version`, `apply_policy`) and the scalar codecs.
/// - `2` — DRS-E1 increment 3 (S-CHAIN-W): the `undo_log` table (first
///   Rust-only table; `TableOrdinal` 49) and its `UndoLog` row codec
///   (commit 1); the connect write set's value codecs — `BlockInfo`,
///   `TxIndex`, `OutTx`, `OutKey`, `TxOutputIndices`, `CurveTreeRoot` — pinned
///   to the LMDB layouts minus the collapsed key (commit 2). Ordinals are
///   now load-bearing, so any later reorder **or removal** in the `tables!`
///   list is also a bump.
/// - `3` — DRS-E1 increment 4 (S-CHAIN-R) layout commit, first half: the
///   value side is typed (§11.1(f), `codec::shape`). Every table's value is
///   `Coded<V>` / `Blob<K>` / `Unshaped`; each value `TypeName` in the
///   catalogue moved, and every fixed-width codec table now declares its
///   width to the engine (a leaf-page layout change from `&[u8]`, which is
///   variable-width). No codec's **bytes** moved — the row fixtures are
///   unchanged — so the digest is unchanged; the file format is not.
/// - `4` — DRS-E1 increment 4 (S-CHAIN-R) layout commit, second half — the
///   three S-CHAIN-W amendments (`DRS_E1_SCHAIN_R.md` §3.7): **A1**
///   `BlockInfo` grows `cumulative_tx_count` and
///   `long_term_effective_median` (88 → 104 B; FL-R3-STORE, Q4) and
///   `ConnectFacts` a seventh passed-through fact, so `PassedThroughFacts`
///   gains a bit; **A2** the seal creates every table with a writer (SCR-17);
///   **A3** `txs_pqc_auth_hash` (`TableOrdinal` 50, the second Rust-only
///   table; `PDM-Q-F26`). Row fixtures move for `block_info` and
///   `passed_through_facts`; the catalogue gains a row.
/// - `5` — `spent_keys` value is [`Present`](super::Present) (`shekyl::Present`),
///   not redb's `()`. Completes §11.1(f): every map value is a named shape.
///   Zero stored bytes change; the `TypeName` is a layout change.
/// - `6` — DRS-E1 increment 5 (S-OUT-KI) layout commit (`DRS_E1_SOUT_KI.md`
///   §3.4, SOK-1 / SOK-Q1 arm A): `output_amounts` is a keyed
///   `(amount, amount_index) → Coded<OutKey>` table, not a multimap — redb
///   has no seek within a key's members, so the ported multimap's point read
///   walked the whole amount-0 bucket; the tuple key is LMDB's `DUPSORT`
///   pair as a key, same logical content, same order, O(log n). `OutKey`
///   drops the `amount_index` prefix its key now carries (96 → 88 B). The
///   catalogue has no multimap left, so the journal's `MultiInserted` (tag
///   2) is retired and the tag RESERVED; `U64PrefixBytes`, `SetTable` and the
///   multimap `UndoTarget` are deleted. Row fixtures move for `out_key` and
///   `undo_log`; the catalogue row for `output_amounts` moves.
/// - `7` — DRS-E6 slice 2 (`CHAIN_RULES_SLICE_2.md` §4.3, Q5), the first
///   passed-through fact deleted by the row that derives it:
///   `cumulative_difficulty` leaves `ConnectFacts` (the validator derives it,
///   CEN-D4, and `connect` reads it off the verdict), so `FACT_FIELDS` loses
///   its name and `PassedThroughFacts` its accepted vocabulary shrinks
///   7 → 6. Zero bytes of any table change; the `passed_through_facts` cell's
///   fixtures move.
/// - `8` — the `Rebond` → `Reinstate` rename: the table
///   `archival_bond_rebond_log` becomes `archival_bond_reinstate_log`.
///   **Zero stored bytes change, and no codec, fixture or digest input
///   moves** — the catalogue row is renamed and nothing else. It is a layout
///   bump for the same reason `5` was: a table's *name* is part of the
///   layout, because an old binary looks it up by that name at `open_table`
///   and does not find it. The wire is untouched (the `Reinstate` bond-post
///   kind keeps discriminant `1`, and the FFI error-code values are
///   unchanged); this bump is about the store's file, not the chain's bytes.
/// - `9` — DRS-E1 S-CURVE (`DRS_E1_SCURVE.md` §4): three curve-tree tables
///   leave `Unshaped`. `curve_tree_leaves` → `Coded<tree_leaf>` (128 bytes,
///   the C++ row as-is); `curve_tree_layers` re-keys from the packed
///   `(layer << 56) | chunk` `u64` to the tuple `(u8, u64)` (`SCU-Q3`) with
///   `Coded<layer_hash>` values; `curve_tree_meta` collapses three
///   string-keyed cells into **one** `Coded<curve_tree_state>` row under the
///   unit key (`SCU-Q1`), written `EMPTY` by the seal. Leaf and hash bytes
///   are unchanged; the layer key and the meta row are new layouts. Four
///   codec fixtures are born; the digest's root family (`curve_tree_roots`)
///   does not move.
/// - `10` — two tables leave the catalogue with the C++ tx-data prune
///   (`PDM-Q7`'s stripe engine went first, on #821; this is the rest):
///   `txs_prunable_tip` (#8, the engine's tip index, write-never) and
///   `output_metadata` (#48, the C++ prune's post-discard scan cache, whose
///   read chain was dead two levels deep). **Zero stored bytes of any
///   surviving table change**, but every ordinal after #8 shifts by one and
///   `undo_log` by two — and the pop journal persists ordinals, so a v9
///   journal names the wrong tables under v10. Layout bump; pre-genesis
///   delete-and-resync. The uniform discard that replaces both is S-PRUNE
///   (`DRS_E1_SPRUNE.md`), which will mint what it needs against the tx
///   unit rather than inherit either row. LMDB moved `14 → 15` in the same
///   PR (the X-macro is the bijection's other half).
/// - `11` — DRS-E1 S-ARCH (`DRS_E1_SARCH.md` §4): six archival tables
///   leave `Unshaped`. `archival_bond` → `[u8; 32] → Coded<BondRecord>` (the
///   persisted bond record's first Rust type, re-specified from
///   `ArchivalBondValue` v7 — same semantics, its own encoding, `SAR-Q3`);
///   `archival_serve_credit` → the tuple `(persona, shard, epoch, height)`
///   → `Present` (the 56-byte pack becomes a component-wise key);
///   `archival_r_market` → `(u64, u64) → Coded<RMarket>`;
///   `archival_sigma_work` → `Coded<SigmaWorkMilli>`; `archival_budget` →
///   `Coded<AtomicUnits>`; `archival_bundle_references` →
///   `Blob<BundleReferencesBytes>`; and `properties` gains the
///   `archival_last_slash_epoch` cell. Five codec fixtures are born
///   (`bond_record`, `r_market`, `sigma_work_milli`, `settlement_epoch`,
///   `shard_id`). The digest's families do not move (§7.1.1 excludes
///   `archival_*`); the layout does.
/// - `12` — DRS-E1 S-POOL (`DRS_E1_SPOOL.md` §4): **the pool leaves the
///   consensus file.** `txpool_meta` and `txpool_blob` are evicted from
///   this catalogue (`DAEMON_REDB_STORE.md` §5.1's pick, built) — which
///   moves every later table's ordinal by two, so a v11 pop journal names
///   the wrong tables under v12 — and the pool file is born: its own
///   `redb::Database` (`crate::pool`), three tables (`pool_meta` →
///   `[u8; 32] → Coded<PoolRecord>`, `pool_blob` → `Blob<PoolTxBytes>`, its
///   `pool_header`), one layout number for the crate's two files
///   (`SPL-Q8` as built: the pool file seals this constant in its own
///   header cell and is **recreated**, not refused, at another value).
///   `pool_record` is the persisted `txpool_tx_meta_t` re-specified as
///   `RelayState` — the phase enum is chosen by provenance, so an
///   originated entry is `Held` or `Block` and an arrival is `Stem`,
///   `Fluff` or `Block`; two fixtures are born (`pool_record`,
///   `pool_tables`). No digest family
///   moves: the pool was never in one (§11.2).
/// - `13` — DRS-E1 S-ALT (`DRS_E1_SALT.md` §4): **the alt-chain store
///   stays in this file and takes its shape.** `alt_blocks` →
///   `LmdbHashKey → Coded<AltBlock>` — the C++ `alt_block_data_t ‖ blob`
///   re-specified as one record: the `u128` as one field, the weight's
///   zero sentinel as `None`, the block bytes and the reorg-survival
///   attestation witness as fields (`SAL-Q2`). One fixture is born
///   (`alt_block`). `archival_alt_attestation_witness` is **folded** into
///   that record and leaves this catalogue (`FOLDED_INTO`, SAL-2) — every
///   later table's ordinal moves by one. No digest family moves: the alt
///   surface is `Excluded` (§11.2), and a write to it moving no digest is
///   now a test rather than a declaration (SAL-15).
/// - `14` — DRS-E1 S-PRUNE (`DRS_E1_SPRUNE.md`): **the retention prune.**
///   `properties` gains the `undo_log_floor` cell — the lowest height whose
///   `undo_log` row the boundary batch kept, written monotone as rows below
///   `tip − retention` are retired, read by `pop` to tell *pruned below*
///   from *lost*. No table moves; the body discard stores nothing (its set
///   is named by the epoch). `txs_pqc_auths` re-grades `AppendMostly →
///   Excluded` in the accumulator matrix: this surface deletes its rows,
///   and the permanent `txs_pqc_auth_hash` row is the append-mostly one.
/// - `15` — DRS-E3 (`DRS_E3_CURVE_WRITER.md` §3.7, commit 1): **the
///   curve-tree writer's tables.** Four X-macro tables are **not ported**
///   (`NOT_PORTED`, the bijection gate's fifth direction): the pending set
///   is a view of the block index (maturity is `f(height, is_miner)`), two
///   were the C++'s pop journals (the `undo_log` is ours), and the
///   checkpoint row is a view of the meta row — every later table's ordinal
///   moves. `output_to_leaf` / `leaf_to_output` take types
///   (`TreePosition` / `GlobalOutputIndex`, the drain-order bijection,
///   SI-17). `curve_tree_leaf_counts` is born, Rust-only: the count at each
///   height, keyed as the roots are (`CTW-Q4`). No digest family moves.
///   The same increment (commit 5) deletes `root_after` from `ConnectFacts`
///   — `validate` derives it, `connect` records the verdict's — so
///   `FACT_FIELDS` loses its name and the `passed_through_facts` vocabulary
///   shrinks 6 → 5 under this one bump (the `7` mechanism, second instance).
/// - `16` — E6 slice 7 commit 5 (`CHAIN_RULES_SLICE_7.md` §5 row 5):
///   **four passed-through facts become the verdict's.** `validate` derives
///   the two block-weight medians (CEN-G6/G6b), the block's weight and
///   long-term weight, the paid reward and the advanced accumulator
///   (CEN-F14b, G12); `connect` records `ValidatedBlock::{weights,
///   emission}`. `weight`, `long_term_weight`, `long_term_effective_median`
///   and `coins_generated` leave `ConnectFacts` and `FACT_FIELDS`, so the
///   `passed_through_facts` vocabulary shrinks 5 → 1 (`burned` remains for
///   wave B) — the `7` mechanism, third instance. No table moves; no digest
///   family moves: the cells hold the same columns, now written from the
///   verdict.
/// - `17` — E6 slice 7 wave B (`CHAIN_RULES_SLICE_7.md` §5 row 9): **the
///   last passed-through fact becomes the verdict's, and the cell goes.**
///   `validate` derives the fee split (CEN-F17 / G11) and `connect` records
///   `ValidatedBlock::emission`'s burn; `burned` leaves `ConnectFacts`,
///   which leaves with it — `Fact`, `Origin`, `FACT_FIELDS` and
///   `PassedThroughFacts` are deleted rather than kept as a permanent
///   `Derived` (rule 15). The `passed_through_facts` **property cell is no
///   longer written or read**: the catalogue loses a row and the seal
///   writes one cell fewer, which is the layout change (a `16` file has a
///   cell this binary does not know; the seal refuses it — rebuild, never
///   migrate). No table moves; no digest family moves.
/// - `18` — the `SHT-Q2` build (`ARCHIVAL_SHARD_T_DERIVATION.md` §8.6,
///   RULED 2026-09-29): **shards are cut by archival length.**
///   `txs_archival_len` is born, Rust-only, appended at ordinal 43: each
///   transaction's `|prunable| + |pqc_auths|`, sparse (present ⇔ `> 0`),
///   never pruned. `block_info` widens 104 → 112 bytes with
///   `cumulative_archival_len`, the running total every shard boundary is
///   read off (`⌊C / W⌋`), widened under S-CHAIN-R's Q4 ruling. The prune
///   stores nothing new: `D(E)` is still named by the epoch. Digest v0 reads
///   `block_info` by `bi_hash` alone, and the new table is outside the
///   digest domain, so no digest family moves.
/// - `19` — DRS-E4 commit 1 (`DRS_E4_ARCHIVAL_WRITER.md` §3.3, §3.4, §6):
///   **the archival write surface's tables decided.** Seven X-macro tables
///   leave as `NOT_PORTED` — five C++ pop journals and the epoch-close log
///   (the undo log holds their pre-images), the per-height accrual rows (a
///   view), the retired freeze registry — and the ordinals of every later
///   table shift (`txs_archival_len` 43 → 37), which is the layout change:
///   an undo row written under `18` names targets by ordinal.
///   `archival_slash_log` and `archival_slash_applied` gain their types
///   (`(u64, u32) → slash_log_entry`, `([u8; 32], u64, u64) → Present`);
///   `archival_budget_accruing` is born Rust-only. No digest family moves
///   yet (`digest_v1` is commit 6's).
/// - `20` — DRS-E4 commit 5 (`DRS_E4_ARCHIVAL_WRITER.md` §3.2 phase 9,
///   §3.5, `ARW-Q3`): **the undo log gains a third entry kind.** The
///   epoch close deletes `archival_budget_accruing[E]` in the transaction
///   that writes `archival_budget[E]`, and the store's first journaling
///   delete records `Removed { table, key, prior }` under **tag 4**
///   (`codec/undo.rs`); a `19` file's undo rows decode under `20`, but a
///   `20` row with a tag-4 entry is a corrupt cell to `19`'s decoder and
///   the pop it would drive must not be attempted. No table or digest
///   family moves.
/// - `21` — the txid binds the archival length (`SHT-Q2`,
///   `GENESIS_TX_WIRE_FORMAT.md` §11). **Content, not layout:** no table,
///   codec or fixture moves, but the bytes a connect stores for the same
///   chain do — `tx_indices` is keyed by the txid and every block body lists
///   its transactions by it, and every non-coinbase txid changed. A store
///   written under `20` or earlier names its spends by ids this binary does
///   not compute, and would halt at its first skeleton rebuild as
///   corruption; the bump refuses it at open with the true reason. LMDB
///   took `VERSION` 15 → 16 with the same change, for the same reason.
/// - `22` — the settlement writer's tables (`ARCHIVAL_SETTLEMENT_WRITER.md`
///   §14, `SO-D10`). `archival_settlement` leaves `Unshaped` for
///   `([u8; 32], u64, u64) → settlement_row` and is sealed from here on;
///   `archival_issued_draw` (`(u64, [u8; 32], u64, u64, u32) →
///   issued_draw`) and `archival_issued_digest` (`u64 → issued_digest`) are
///   born Rust-only, appended at ordinals 38 and 39 so no existing ordinal
///   moves. A `21` file lacks all three, and `header::verify` would refuse
///   it as a sealed file missing a table (SI-7); the bump refuses it at
///   open with the true reason. No snapshot family moves: none of the
///   three has a C++ counterpart to compare.
/// - `23` — the secret draw's per-block state and the drawable set's
///   digest (`ARCHIVAL_SETTLEMENT_WRITER.md` §16, `SO-D12` increment 1).
///   `archival_block_draws` (`u64 → block_draws`, 17 bytes) and
///   `archival_drawable_digest` (`u64 → drawable_digest`) are born
///   Rust-only, appended at ordinals 40 and 41 so no existing ordinal
///   moves. No block writes either yet. A `22` file lacks both, and
///   `header::verify` would refuse it as a sealed file missing a table
///   (SI-7); the bump refuses it at open with the true reason. No snapshot
///   family moves: neither has a C++ counterpart to compare.
/// - `24` — DRS-E5 (`DRS_E5_POOL_ALT_PRUNE.md` §2.1, CEN-K8): **the alt
///   record loses its supply word.** `alt_block` drops `coins_generated`,
///   the C++ `alt_block_data_t`'s coinbase-paid approximation that nothing
///   consensus-bearing read; the Rust admission tier reads no executed
///   fact and derives none, and promotion re-derives supply by executing
///   the chain. The same unreleased layout drops the weight's presence
///   byte: `block_weight` is `BlockWeight`, eight bytes, always, and a
///   zero weight is a codec refusal. Admission always measured one; the
///   absence arm had no writer, and a later demotion does not inherit it.
///   The fixture `alt_block` re-pins for both; no table moves. A `23`
///   file's alt rows would decode with their block bytes mis-framed, so
///   the bump refuses the file at open rather than
///   letting `decode` report a parse failure as corruption. The refusal
///   is `header::verify`'s
///   [`StoreCannot::SchemaVersionMismatch`](crate::store::StoreCannot::SchemaVersionMismatch),
///   raised before any table is read — AL3's drop of the alt table at
///   init never runs on a `23` file — and the operator path is the one
///   every bump has: no migration ladder exists; rebuild the store from
///   the block corpus (`15-deletion-and-debt.mdc`, the pre-genesis
///   migration path). (Both this change and `23` were cut from `22`
///   on concurrent lanes; the merge ordered them by landing.)
/// - `25` — the bond record carries the persona's receipt key
///   (`FN_DSA_HYBRID.md` §8, increment 3; `ARCHIVAL_SERVE_CREDIT_SPEC.md`
///   §6.3). `bond_record` gains `receipt_sign_pk`: exactly 1,837 bytes
///   (`RECEIPT_SIGN_PK_LEN`, the canonical Ed25519 + FN-DSA-1024 hybrid
///   public key a JoinMarket commits), **fixed-width with no length
///   prefix**, directly after `bond_spend_pk`. The key is mandatory — a
///   JoinMarket has one wire form and it carries one — so every record
///   has it and every stored record moves by those bytes: a `24` file's
///   `archival_bond` rows would decode with their endpoint and everything
///   after it read as key bytes, and the bump refuses the file at open
///   instead. `bond_record.snap` moves in both fixtures; no table,
///   ordinal or property cell moves. The archival snapshot's
///   `archival_bond` family encodes through this codec, so a trace
///   captured under an earlier layout holds bond rows this store does not
///   write, and the C++ export cannot push one at all (its record has no
///   receipt key): `FN_DSA_HYBRID.md` `FND-19`, `FND-20`. One bump for
///   the layout this change ends on; it is `25` because the draw-state
///   tables took `23` and the alt record `24` while it was open, and it
///   is independent of both.
/// - `26` — the proof-of-work hash is recorded beside the block (DRS-E5
///   switch PR; `DRS_E5_POOL_ALT_PRUNE.md` 2026-10-15 ruling 3).
///   `block_pow` (`u64 → recorded_pow`, 64 bytes: seed ‖ pow) is born
///   Rust-only, appended at ordinal 42, written by `connect` for every
///   block; `alt_block` gains the same 64 bytes after its cumulative
///   difficulty, written by AL1 from the cheap tier's verdict. A `25` file
///   lacks the table and its alt rows would decode with the block bytes
///   mis-framed, so the bump refuses it at open; `alt_block.snap` re-pins
///   and `recorded_pow.snap` is new. Rebuild from the block corpus, as at
///   every bump.
/// - `27` — `alt_block_bodies` (`LmdbHashKey → alt_bodies`, Rust-only,
///   ordinal 43) is born: an alternative block's listed bodies are
///   consensus data the switch connects, so the store holds them beside the
///   alt row instead of the pool (DRS-E5 PR-b; the review of #1102, B1).
///   `alt_bodies.snap` is new and `tables.snap` re-pins; no existing table,
///   ordinal or property cell moves. The pool file leaves this number
///   (`SPL-Q8` as ruled, 2026-10-17): `pool_record.snap` and
///   `pool_tables.snap` move to `pool_schemas/` under the pool file's own
///   `POOL_SCHEMA_VERSION` (`crate::pool`), whose history records the
///   record's reshaping in the same PR. A `26` chain file is refused, as
///   at every bump.
/// - `28` — the Release journal (`ARCHIVAL_SETTLEMENT_WRITER.md` §16,
///   `SO-D12` increment 2). `archival_release_journal` (`(u64, [u8; 32]) →
///   bond_record`, the record a Release replaced) is born Rust-only,
///   appended at ordinal 44, written by `connect` for every Release and
///   retired at the slash log's floor. The same increment gives
///   `archival_drawable_digest` its writer: every block at an epoch's
///   open, genesis included, writes the epoch's digest, which the
///   settlement pass checks. A `27` file lacks the table and holds no
///   digest for the epochs it opened, so its first settlement would halt;
///   the bump refuses it at open instead. No value codec moves:
///   `bond_record.snap` and `drawable_digest.snap` are unchanged, and
///   `tables.snap` gains the row. Rebuild from the block corpus, as at
///   every bump.
/// - `29` — a settled epoch's market membership is frozen at its pass
///   (`ARCHIVAL_SETTLEMENT_WRITER.md` §17, `SO-D12h`).
///   `archival_complete_trees` (`u64 → complete_tree_set`: a `u32` count
///   and the persona ids, strictly increasing) is born Rust-only, appended
///   at ordinal 45, written by the slash pass beside `archival_sigma_work`
///   for every settled epoch. A `28` file lacks the table, and a claim on
///   one of its settled epochs would find `Σwork` without the set (SI-31),
///   so the bump refuses it at open; `complete_tree_set.snap` is new. The
///   per-epoch retirement of the same change moves no row's bytes, and the
///   Release journal's horizon moves from the slash log's floor to one
///   above `h_open` of the settling family's oldest kept epoch, which
///   moves no row's bytes either. Rebuild from the block corpus, as at
///   every bump.
/// - `30` — the draw count (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §4.3, §10,
///   `SO-D12` increment 3). `BlockDraws` gains `issued_short` (a `u32`
///   before the revealed flag), so a `29` row would decode as a different
///   count; `block_draws.snap` re-pins. The table itself is unchanged:
///   every connect now writes the row, and the boundary batch retires
///   below the draw-rows floor. A `29` file is refused at open. Rebuild
///   from the block corpus, as at every bump.
/// - `31` — the support stream (`ARCHIVAL_SUPPORT_DRAW.md` §5).
///   `archival_support_unissued` (`(persona, epoch) → support_count`) and
///   `archival_support_block` (`height → support_count`) are born
///   Rust-only, appended at ordinals 46 and 47, and with them
///   `archival_support_issued` (`(epoch, persona, height, draw) →
///   support_issued`) and `archival_support_settlement`
///   (`(persona, epoch) → settlement_row`) at ordinals 48 and 49. A `30`
///   file lacks all four, so a support settlement would read a row the
///   file cannot hold; the bump refuses it at open. `support_count.snap`
///   and `support_issued.snap` are new and `tables.snap` gains the four
///   rows. Rebuild from the block corpus, as at every bump.
/// - `32` — the `following_degraded` latch (`DRS_X_STORE_FLIP.md` DX-Q2
///   item 8; `P2P_3_CHAIN_SYNC_BRIEF.md` §A item 7). One engine-local
///   `properties` cell whose value is the evidence (`following_degraded`:
///   the fork height, the heavier tip, its work). No table changes and no
///   row moves; `properties.snap` gains the cell and `following_degraded.snap`
///   is new. A `31` binary does not know the cell, so the bump refuses a
///   `32` file under it. Rebuild from the block corpus, as at every bump.
/// - `33` — the bundle queue and the body store
///   (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, `SO-D12` increment 4c).
///   `archival_bundle_queue` (`h → queued_bundle`) and
///   `archival_bundle_body` (`prunable_hash → queued_body`) are born
///   Rust-only, appended at ordinals 50 and 51. A `32` file lacks both, and
///   a `32` binary would open a `33` file without reconciling a queue it
///   does not know, so the bump refuses either at open. `queued_bundle.snap`
///   and `queued_body.snap` are new and `tables.snap` gains the two rows.
///   Rebuild from the block corpus, as at every bump.
/// - `34` — two archival families for kinds that do not exist leave
///   (`DAEMON_REDB_STORE.md` §7; rule 23): `archival_bond_unbond_log`
///   (`Unbond` is `Release`'s old name) and `archival_bond_holdings_update_log`
///   (`HoldingsUpdate` REJECTED 2026-09-20). Neither had a table in this
///   store (`NOT_PORTED`), but each held a bit in [`FamilySet`], so every
///   family after them moves down two bits and a stored apply-policy or
///   provenance cell would name the wrong families; `family_set.snap`
///   re-pins. In the same bump the catalogue drops its two dead tables,
///   `txs` (never written, DRS-W4) and `hf_starting_heights` (never
///   written, DRS-W5), so every ordinal from `txs`' (3) on moves and an
///   undo-log entry written under `33` would name the wrong
///   table; and `hf_versions` is renamed `rule_set_in_force`, what its
///   rows are (CEN-B3's belt), so a `33` binary would not find it by name.
///   With no table left `Unshaped`, every catalogued table is sealed.
///   `tables.snap` re-pins. No row's bytes move. A `33` file is refused at
///   open. Rebuild from the block corpus, as at every bump.
///
/// - `35` — the support schedule joins the connect path (`SO-D12` 4b §5.1
///   item 3; S1, ruled 2026-11-01). `archival_support_block`'s value goes
///   from a `support_count` (four bytes) to the block's `support_seats`
///   (`count_le4 ‖ count × persona[32]`, strictly increasing), so a `34`
///   row does not decode as one; `support_seats.snap` is new and
///   `tables.snap` re-pins the row. In the same bump the epoch snapshot
///   gains its support members and archive width under the
///   `shekyl/archival-drawable-epoch-v2` digest, so every
///   `archival_drawable_digest` row a `34` binary wrote is a `-v1` digest
///   the settlement compare would refuse. A `34` file is refused at open.
///   Rebuild from the block corpus, as at every bump.
///
/// - `36` — the switch (`SO-D12` 4b; `ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.3,
///   `SCS-P34`): the header's last 32 bytes are the section root, a root
///   over the references of the bundles a block admits, and every
///   network's genesis commits the empty section's root, so every genesis
///   hash and network id moved. The block's sidecar becomes its bundle
///   references (§7.5): `archival_attestation_witness` is
///   `archival_bundle_references`, keyed by height as before, its value
///   `BundleReferences::encode` (a length-framed section) where it was
///   witness bytes, and `alt_block`'s optional witness is the same section.
///   The table keeps its ordinal; the digest's family keeps its position.
///   The support carry moves onto the block's row (SI-43 restated):
///   `archival_support_block[h]` is `support_row`, the seats and the carry
///   the block leaves (`carry_after`, sparse), and the next block steps
///   from it. `archival_support_unissued` is deleted, so the five tables
///   after it each move up one ordinal (`archival_support_block` 44 through
///   `archival_bundle_body` 48). `support_row.snap` replaces
///   `support_seats.snap` and `support_count.snap`, and `tables.snap`
///   re-pins. `archival_complete_trees` (layout 29) is deleted with SI-31:
///   a complete tree lists no shard (CEN-J14), so no gather credits one
///   and the set each pass froze was always empty. The five tables after
///   it move up one ordinal again (`archival_support_block` 43 through
///   `archival_bundle_body` 47), and `complete_tree_set.snap` is removed.
///   `archival_serve_credit` (ordinal 16) is deleted with the serve-credit
///   input (the switch's C7), and with it SI-15 and the reads A3–A5: every
///   table after it moves up one ordinal, and `tables.snap` re-pins. The
///   `ServeCredit` archival family goes too, so each later family's bit in
///   a stored `family_set` moves down one and `family_set.snap` re-pins.
///   The alt-chain family is named for what it holds:
///   `archival_alt_attestation_witness` is `archival_alt_section_references`,
///   its bit unchanged. A `35` file is refused at open. Rebuild from the block corpus, as at
///   every bump.
///
/// - `37` — the relay resends this node's own bundles
///   (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5, "Resend"; ruled 2026-12-24), so
///   which queued bundles this node filed is stored:
///   `archival_bundle_filed` (`h → filed_mark`), Rust-only, appended at
///   ordinal 47 and `Excluded` from every chain-state digest. The mark is
///   the bundle's prunable hash and the residence of its queue entry,
///   which starts at one and increases when a pop returns the bundle. No
///   earlier row's bytes move. A `36` binary would open a `37` file and
///   never drop a mark, so the bump refuses it at open. `tables.snap`
///   gains the row. Rebuild from the block corpus, as at every bump.
///
/// - `38` — a bond records the hash of its release's two outputs
///   (`REGISTERED_EXIT_OUTPUTS.md` REO-D2): `bond_record` gains
///   `exit_outputs`, 32 fixed-width bytes after `endpoint`, written once at
///   JoinMarket connect. The record's length moves, so a `37` record does
///   not decode under `38`; the bump refuses the file at open.
///   `bond_record.snap` re-pins. Rebuild from the block corpus, as at every
///   bump.
///
/// - `39` — the claim reads one persona's view
///   (`CLAIM_VERIFY_PERSONA_VIEW.md`, ruled 2026-12-27). Two Rust-only
///   tables are appended, `Excluded` from the audit digest like every
///   table LMDB never had: `archival_market_member`
///   (`(persona, epoch) → served_count`, ordinal 48), each member's count
///   of Served rows at a settled epoch, written by the slash pass beside
///   `archival_sigma_work` (CVP-D2); and `archival_shard_close`
///   (`shard → block height`, ordinal 49), the height of the block whose
///   archival fold closed the shard, written beside its `block_info` row
///   (CVP-D4). No earlier row's bytes move, but a `38` file holds no member
///   row or close row for what it connected, and a claim or a gather would
///   read those absences as faults, so the bump refuses it at open.
///   `tables.snap` gains the rows and `served_count.snap` is new. Rebuild
///   from the block corpus, as at every bump.
///
/// [`FamilySet`]: crate::family_set::FamilySet
pub const SCHEMA_VERSION: SchemaVersion = SchemaVersion::new(39);

/// A layout version as stored in the `schema_version` cell.
///
/// A newtype rather than a bare `u64` so a height or a count cannot be
/// handed to the version check by mistake, and so the cell has its own
/// snapshot under its own name. Per rule 142's *envelope vs payload*
/// distinction this is the **payload/layout** version: it is what the
/// store's bytes are laid out under, and there is no envelope version
/// because redb owns the file container (§11.1(c)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion(u64);

impl SchemaVersion {
    /// Wrap a raw version number.
    #[must_use]
    pub const fn new(v: u64) -> Self {
        Self(v)
    }

    /// The raw number, for diagnostics.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl core::fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "schema v{}", self.0)
    }
}

impl Canonical for SchemaVersion {
    const NAME: &'static str = "schema_version";
    const FIXED_WIDTH: Option<usize> = <u64 as Canonical>::FIXED_WIDTH;

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.encode_into(out);
    }

    fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        u64::decode(bytes)
            .map(Self)
            .map_err(|e| e.in_codec(Self::NAME))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_version_is_pinned_and_encodes_as_u64_le() {
        // Moves with every layout bump, on purpose: the history list above
        // this constant is the record, and this line is what makes a bump
        // without a history entry visible in review.
        assert_eq!(SCHEMA_VERSION, SchemaVersion::new(39));
        assert_eq!(SCHEMA_VERSION.encode(), [39, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            SchemaVersion::decode(&[39, 0, 0, 0, 0, 0, 0, 0]),
            Ok(SCHEMA_VERSION)
        );
    }

    #[test]
    fn a_length_error_names_the_version_codec() {
        assert_eq!(
            SchemaVersion::decode(&[1, 0]),
            Err(CodecError::Length {
                codec: "schema_version",
                expected: 8,
                actual: 2
            })
        );
    }

    #[test]
    fn display_says_what_kind_of_version_it_is() {
        assert_eq!(SchemaVersion::new(7).to_string(), "schema v7");
    }
}
