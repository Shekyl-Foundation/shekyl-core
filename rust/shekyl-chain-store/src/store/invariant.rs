// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The `SI-` register's code form.
//!
//! One variant per **`built`** row of `STORE_INVARIANT_REGISTER.md` §2;
//! `check_store_invariant_register.py` holds the two to a bijection in both
//! directions, so a variant with no row and a `built` row with no variant
//! are each red. A `ruled` row has no variant until the increment that first
//! enforces it lands (rule 23: no symbol before its producer).
//!
//! A value of this type is the payload of
//! [`StoreError::InvariantViolated`](super::StoreError::InvariantViolated):
//! the store was handed something that breaks its own coherence, so either
//! the validator has a hole or the file is corrupt. It is **fatal** (register
//! §1) and it **never** becomes a consensus verdict — C2-R8 Q2's conversion
//! ban, gated by `check_store_error_conversion_ban.py`. Once S-CHAIN-W's
//! writer refuses one, the tip carries it (`ChainTip.connect`,
//! `DAEMON_REDB_STORE.md` §3.6.2) so an operator can read which belt caught
//! the hole; that is why the type is `Copy + Eq` and names its row.

use crate::codec::CodecError;

/// A store invariant that the store itself enforces at the write, named by
/// its register row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreInvariant {
    /// **SI-1** — `spent_keys` is a set: inserting a key image already
    /// present is fatal.
    ///
    /// The belt beneath CEN-L1 / CEN-I7. A validator that admits a
    /// double spend has a hole; this is the store refusing to record what
    /// the rule should have refused, not a second copy of the rule.
    KeyImageNotFresh,
    /// **SI-2** — a connecting block's parent is the block recorded at
    /// height−1, that block is the tip, and there is one block per height.
    ///
    /// Armed by the parent-is-tip pre-check in `connect` and by the
    /// insert-once handles on `blocks` / `block_heights` / `block_info` /
    /// `rule_set_in_force` / `block_burn`.
    TipMismatch,
    /// **SI-3** — `tx_indices` is keyed by tx hash: inserting a hash already
    /// present is fatal (CEN-G1's belt; CEN-F5's corollary for the miner
    /// tx).
    TxHashNotFresh,
    /// **SI-4** — the curve-tree root at height *h*+1 is written exactly
    /// once per connect and is the root the verdict derived
    /// (`ValidatedBlock::root_after`, DRS-E3 `CTW-Q1`).
    RootRewritten,
    /// **SI-5** — after a pop, the tree's right edge is what its children
    /// say: every layer's last chunk, rebuilt from its stored children with
    /// the rules crate's arithmetic, equals the stored chunk, and the rebuilt
    /// top equals the live root `curve_tree_roots[tip + 1]`
    /// (`DRS_E5_POOL_ALT_PRUNE.md` §2.3). A pop only trims leaves at the end,
    /// so these chunks are the only ones it can change. SI-12 compares the
    /// summary with the same root, but both come back from one undo log; a
    /// pre-image journaled wrong is visible here and not there. Armed by
    /// [`WriteBatch::pop_many`](super::WriteBatch::pop_many) after its pops.
    RightEdgeDiverged {
        /// Where the rebuild and the stored tree first disagree.
        observed: EdgeFault,
    },
    /// **SI-27** — a recorded block passes its own cheap tier. When a
    /// switch demotes the block at `height`, `alt_against` judges it over
    /// the chain below it on a snapshot taken before the switch's write;
    /// a refusal means the store holds a chain that fails its own rules —
    /// the tier is a subset of `validate`, over the same history, under the
    /// same rule set by height, and the local clock only moves the
    /// future-time limit in the block's favour (`DRS_E5_POOL_ALT_PRUNE.md`
    /// §2.3). Armed by [`WriteBatch::refuse_demotion`](super::WriteBatch::refuse_demotion).
    DemotedBlockRefused {
        /// The recorded height the tier refused.
        height: shekyl_types::BlockHeight,
    },
    /// **SI-6** — the undo log's top entry is the tip height, and a pop
    /// consumes exactly that entry.
    ///
    /// Armed at the two places the journal and the tables can disagree:
    /// sealing a height's journal row when one is already recorded there
    /// (the tip moved without its row being consumed), and replaying an
    /// entry whose target is not in the state the entry says it left
    /// (something wrote around the journal). Either way the file's
    /// pre-images no longer describe its tables, so no pop can be trusted
    /// to land on a coherent state; the writer halts (DRS §3.6.2).
    UndoLogIncoherent {
        /// The height whose journal row is at issue.
        height: u64,
        /// Which disagreement was found.
        fault: UndoFault,
    },
    /// **SI-7** — every cell read decodes under its canonical codec; an
    /// undecodable or missing sealed cell is fatal.
    ///
    /// Codecs are strict (`codec` module docs), so this is never "an older
    /// layout" — that is
    /// [`StoreCannot::SchemaVersionMismatch`](super::StoreCannot::SchemaVersionMismatch),
    /// a refusal. Both header cells land in the seal's one transaction, so a
    /// store with a valid `schema_version` and a broken `apply_policy` was
    /// modified by something other than this crate. The same row covers
    /// every typed cell the store reads back, `undo_log` rows included.
    /// Rebuild from the block corpus; there is no repair.
    CellCorrupt {
        /// The cell's key — a `properties` key, or the table name for a
        /// table-valued cell.
        key: &'static str,
        /// What is wrong with it.
        fault: CellFault,
    },
    /// **SI-8** — accumulator arithmetic never wraps: every fold uses
    /// checked arithmetic and an overflow is fatal, never a saturate or a
    /// mint. `total_burned` is the fold this increment writes.
    FoldOverflow {
        /// The `properties` key of the cell whose fold overflowed.
        cell: &'static str,
    },
    /// **SI-13** — a recorded fold never *decreases*: a prefix sum the
    /// store only ever adds to (`block_info.cumulative_tx_count`, S-CHAIN-R;
    /// `block_info.cumulative_archival_len`, `SHT-Q2`, armed by the
    /// retention prune's reads) is never smaller at a later height than at
    /// an earlier one. SI-8
    /// guards the write (no wrap); this is the read-side form. Like
    /// [`WorkNotIncreasing`](Self::WorkNotIncreasing) it is not armed by a
    /// write site but by a rule reading the store: CEN-F20's volume window is the
    /// difference of two prefix sums, and a negative difference is
    /// `Corrupt::TxCountNotMonotone { at }`, which the ingest pipeline hands
    /// to [`WriteBatch::refuse_corrupt`](super::WriteBatch::refuse_corrupt)
    /// to arm this row. Never a saturated zero: a zero window would price
    /// the chain as dormant, a wrong answer that looks valid.
    FoldNotMonotone {
        /// The `block_info` cell whose fold decreased.
        cell: &'static str,
        /// The later height, whose value is below an earlier one's.
        height: u64,
    },
    /// **SI-10** — recorded cumulative work strictly increases with height:
    /// `block_info[h].cumulative_difficulty > block_info[h−1].cumulative_difficulty`
    /// for every recorded `h ≥ 1`, because every block's target is at least
    /// one (CEN-D6: `Difficulty` is non-zero and LWMA-1 floors at one).
    ///
    /// The belt beneath CEN-D4. Unlike the rows above it is **not armed by a
    /// store write site** — the store records the work the verdict carries
    /// and computes none (C2-R8 Q4) — but by the **validator reading the
    /// store**: `D4`'s window walk over `BatchView` observes a height whose
    /// work is not above its parent's — a decrease or an equal pair
    /// (`Corrupt::CumulativeDifficultyNotMonotone { at }`) — and returns a
    /// `Fault::Corrupt`, which the ingest pipeline hands to
    /// [`WriteBatch::refuse_corrupt`](super::WriteBatch::refuse_corrupt) to
    /// arm this row. The validator saw what a belt would have seen; the
    /// store's halt is the consequence (DRS-E2 RD-Q4).
    WorkNotIncreasing {
        /// The recorded height whose cumulative work is not above its
        /// parent's — or, for a window that derived zero, the connecting
        /// height whose window it was.
        height: u64,
    },
    /// **SI-9** — store-derived ids are dense and fresh: `tx_id`,
    /// `output_id` and the per-amount `amount_index` are the owning table's
    /// entry count at write time, and the slot an insert targets under one
    /// is absent.
    ///
    /// Pure storage integrity — no consensus twin (SCW-4), which is why it
    /// is not folded into SI-3: R8-Q1's three-arm test needs rule-twinned
    /// belts and pure invariants to stay distinguishable.
    IdNotFresh,
    /// **SI-11** — `curve_tree_leaves` is dense over `[0, leaf_count)`:
    /// the summary row's count (`curve_tree_meta`, `CurveTreeState`) is the
    /// leaf table's entry count, and every position below it has a row.
    /// The reads assert it instead of assuming it (DRS-E1 S-CURVE §3.3,
    /// SCU-3).
    ///
    /// Armed by the reads and by the writer (`grow.rs`, DRS-E3). The payload
    /// says which observation fired: [`LeafDensity::Length`] is the summary
    /// read comparing the count with the table's length, [`LeafDensity::Hole`]
    /// is the leaf walk naming the first missing position in the range it was
    /// asked for, [`LeafDensity::NotContinued`] is the writer finding the
    /// verdict's starting count is not the summary's, and
    /// [`LeafDensity::Occupied`] is the writer finding a position it is about
    /// to append already holds a row. A length-preserving hole (a missing
    /// position made up for by a row past the count) is visible to the walk
    /// only.
    LeavesNotDense {
        /// Which disagreement the read observed.
        observed: LeafDensity,
    },
    /// **SI-12** — the summary's root is the live root:
    /// `curve_tree_meta.root == curve_tree_roots[tip + 1]` (or
    /// [`shekyl_types::CurveTreeRoot::EMPTY`] when the chain has no tip),
    /// **including** the seal's [`crate::codec::CurveTreeState::EMPTY`].
    /// Since DRS-E3 the root `connect` records is the validator's derivation
    /// (SI-4), so an EMPTY summary claims nothing has drained and the live
    /// root must be EMPTY too; the grow path (`grow.rs`) moves both together
    /// at the first drain. The summary read compares them on every read
    /// (widened from grown-only 2026-09-27, #878 review: a non-empty live
    /// root beneath the seal's row is a corrupt roots table that CEN-B5
    /// would otherwise judge the honest next header against).
    SummaryRootDiverged,
    /// **SI-17** — `output_to_leaf` and `leaf_to_output` are inverse
    /// bijections over the drained outputs: one position per drained
    /// output, one output per position, neither written twice. Armed by
    /// the connect's phase 3 when either map already holds the key it is
    /// about to insert (DRS-E3 `CTW-4`, §3.7). A drain cannot name a
    /// different number of outputs than leaves: that pair is
    /// [`shekyl_chain_rules::DrainedOutput`], one sequence.
    PositionMapsNotBijective,
    /// **SI-18** — the per-height leaf count advances by exactly what
    /// drained: `curve_tree_leaf_counts[h + 1] − curve_tree_leaf_counts[h]`
    /// is the connect of `h`'s drained leaf count, and the row is written
    /// once per connect. Armed by the writer (`grow.rs`) at the two places
    /// the chain of counts can break: the row it is about to write is
    /// already present ([`LeafCountFault::SuccessorPresent`] — the tip moved
    /// without its count row, or a write bypassed `connect`), or the row
    /// the previous connect wrote does not equal the summary's count the
    /// drain continues from ([`LeafCountFault::PredecessorDisagrees`] — a
    /// historical count nobody would otherwise re-read, which `leaf_count_at`
    /// / `depth_at` would then serve as fact).
    LeafCountNotAdvanced {
        /// Which break the writer observed.
        observed: LeafCountFault,
    },
    /// **SI-19** — a persona has at most one record, and a JoinMarket is
    /// the only insert. `archival_bond[p]` is written insert-once by the
    /// JoinMarket arm and only replaced — a present row, its pre-image
    /// journaled — by every later change (Release, Reinstate, a claim's
    /// record update, a slash); a second insert for a persona is a writer
    /// that re-ran a join. The belt beneath CEN-J14's rule, bound at the
    /// insert handle's open in the archival writer's phase 2 (DRS-E4
    /// §3.2, §4; CEN-L14 site 2).
    BondRecordNotFresh,
    /// **SI-20** — an `Update` of `archival_bond` names a persona the
    /// table already holds. Later changes replace a present row and
    /// journal that pre-image; an absent persona is this row, returned
    /// before any journal entry. There is no summed `bonded_total`: the
    /// total is the rows (`ARW-Q9`, no cell), and a scan of the writes
    /// just performed is those writes. Bound at the replace handle's open
    /// in phase 2 (DRS-E4 `ARW-7`).
    BondRecordAbsent,
    /// **SI-21** — an epoch's frozen rows are two write sets, each whole
    /// and each written once (`SO-D11e`). The close freezes the budget:
    /// `archival_budget[E]`. The slash pass, an epoch later, settles
    /// whole: `archival_sigma_work[E]` with every `(shard, E)` row of
    /// `archival_r_market` its snapshot named — zero rows written, not
    /// skipped (`ARW-Q4`) — and every `(persona, E)` row of
    /// `archival_market_member` for the members it counted (CVP-D2). Each
    /// is insert-once on `E`, so a second write refuses rather than
    /// overwriting (CEN-L14's O-2 adversary). Bound at the four insert
    /// handles' open in phase 9 (DRS-E4 `ARW-8`).
    EpochCloseRewritten {
        /// The epoch a close was already recorded for.
        epoch: shekyl_types::SettlementEpoch,
    },
    /// **SI-44** — a shard closes once. `archival_shard_close[k]` is
    /// written insert-once by the block whose archival fold reached the
    /// shard's end (`shards_closed_by`; `CLAIM_VERIFY_PERSONA_VIEW.md`
    /// CVP-D4), and undone with it. A second insert for one shard is a fold
    /// that closed it twice, refused before any journal entry. Bound at the
    /// insert handle's open in `connect`.
    ShardPlacement(ShardPlacementFault),
    /// **SI-22** — the slash log is dense per height, and every row is an
    /// applied slash. `archival_slash_log`'s rows at height `h` are
    /// `(h, 0) … (h, n−1)` and no other
    /// ([`SlashFault::NotDense`]), and each row's `(persona, shard,
    /// epoch)` is a key of `archival_slash_applied`
    /// ([`SlashFault::AlreadyApplied`]). The applied key names the
    /// persona, so that half is reported per insert rather than bound
    /// once at open. Armed by phase 9 (DRS-E4 `ARW-2`, `ARW-Q2`).
    SlashLogNotDense {
        /// The connecting height.
        height: u64,
        /// Which half of the pair the writer observed.
        observed: SlashFault,
    },
    /// **SI-23** — the accruing table holds at most one row, the open
    /// epoch's. `archival_budget_accruing[E]` is upserted every connect of
    /// epoch `E` and deleted in the transaction that writes
    /// `archival_budget[E]` (`ARW-Q3`, second half); a second row is a
    /// close that did not finish or a re-key, and a stale accumulator is
    /// this refusal rather than a silently wrong operand of the next close.
    /// Armed by phase 9: a row keyed by another epoch when the open
    /// epoch's is written ([`AccrualFault::StaleRow`]), or no row for `E`
    /// when the close deletes it ([`AccrualFault::AbsentAtClose`], the
    /// remove handle's bound row).
    AccruingNotSingular {
        /// Which shape the writer observed.
        observed: AccrualFault,
    },
    /// **SI-24** — the archival fold is the sum of its rows:
    /// `block_info[h].cumulative_archival_len` equals the parent's value
    /// plus the `txs_archival_len` rows (absent ⇔ `0`) of the storage ids
    /// `h` issued (`SHT-Q2`). `connect` writes both from one measurement of
    /// the segments, so they cannot disagree at the write; a disagreement
    /// is a row or a cell changed under the store. Armed by
    /// `archival_fold::block_span`, which the prune descent and the shard
    /// read both call. Either would otherwise place a shard boundary by a
    /// cell the rows do not support.
    ArchivalLengthsDisagree {
        /// The height whose rows were summed.
        height: u64,
        /// What the parent's cell plus the block's rows sum to.
        rows: u64,
        /// What the block's own cell records.
        cell: u64,
    },
    /// **SI-25** — settlement folds the index admission wrote, once.
    /// The `archival_issued_draw` rows of an epoch fold to
    /// `archival_issued_digest[E]` ([`SettlementFault::IndexDrift`]); the
    /// fold counts no more passes for a pair than draws it selected
    /// ([`SettlementFault::PassesExceedCounted`]); the support fold counts
    /// no more passes for a tree than support draws it was issued
    /// ([`SettlementFault::SupportPassesExceedCounted`]); the settlement
    /// beacon is a block strictly below the connecting height
    /// ([`SettlementFault::BeaconNotRecorded`]); and `archival_settlement`
    /// holds one row per `(persona, shard, epoch)`, written once
    /// ([`SettlementFault::AlreadySettled`]). The first four are observed
    /// by the validator, which computes the rows, and arrive through
    /// `refuse_corrupt`; the last is the store's own, at the insert. Armed
    /// by the slash pass (`ARCHIVAL_SETTLEMENT_WRITER.md` §14;
    /// `ARCHIVAL_SERVE_CREDIT_SPEC.md` §9.5 checks 1 and 3).
    SettlementNotSound {
        /// The epoch being settled.
        epoch: shekyl_types::SettlementEpoch,
        /// Which check was observed.
        observed: SettlementFault,
    },
    /// **SI-26** — the slash log is read only where it is kept. An A2 read
    /// (`slash_log_after`, rows strictly above `asked`) whose range starts
    /// below the log's retirement floor would fold a retired range as
    /// "never slashed" and report a removed shard as held; the store
    /// refuses it instead of answering (`PDM-Q-F19` — *asserted where the
    /// scan starts*; `DRS_E4_SLASH_LOG_ROUND.md` `SLK-Q1`).
    ///
    /// The floor is the caller's — computed on the consensus side from the
    /// rule set it runs (`SlashLogFloor`, `SLK-2`) — and this store compares;
    /// it does not source. The two operands are independent: `asked` is an
    /// epoch's open height or a draw's issuing height, the floor is the
    /// horizon's expression, so this arm *can* fail where a comparison at
    /// the writer (whose operand is the horizon's own input) could not
    /// (`SLK-1`). It fires on a **mis-composed schedule**, never on data —
    /// the pass reads inside the settling epoch, `(k + 1)` epochs below the
    /// tip, while the floor is `(k + n)` epochs and a reorg cap below it —
    /// so a hit says the grace, the window, the epoch and the cap no longer
    /// compose to a window the pass reads inside. A reader's defect; fatal,
    /// never a verdict on the block.
    SlashLogReadBelowFloor {
        /// The height the read asked for rows strictly above.
        asked: shekyl_types::BlockHeight,
        /// The lowest retained height under the caller's rule set.
        floor: shekyl_types::BlockHeight,
    },
    /// **SI-28** — the Release journal is read only where it is kept. An
    /// A20 read (`release_journal_after`, rows strictly above `asked`)
    /// whose range starts below `ReleaseJournalFloor` — one above
    /// `h_open` of the settling family's oldest kept epoch, the height the
    /// boundary batch retires below — would restore too few pre-images and
    /// rebuild a drawable set that never was; the store refuses it instead
    /// of answering, as SI-26 refuses A2. The floor is the caller's, and
    /// this store compares. Fires on a mis-composed schedule, never on
    /// data: the walk of the oldest kept epoch starts at that height.
    /// Fatal, never a verdict on the block.
    ReleaseJournalReadBelowFloor {
        /// The height the read asked for rows strictly above.
        asked: shekyl_types::BlockHeight,
        /// The lowest retained height under the caller's rule set.
        floor: shekyl_types::BlockHeight,
    },
    /// **SI-29** — one drawable digest per epoch, written at its open.
    /// `archival_drawable_digest[E]` is written insert-once by the block
    /// at `h_open(E)` and by nothing else ([`DigestFault::Rewritten`]), so
    /// an epoch that settles has one ([`DigestFault::Missing`], observed by
    /// the settlement pass and arriving through `refuse_corrupt`). A
    /// `27`-layout file is refused at open, so a store this crate opens
    /// wrote every open it holds.
    DrawableDigestNotSingular {
        /// The epoch.
        epoch: shekyl_types::SettlementEpoch,
        /// What was observed.
        observed: DigestFault,
    },
    /// **SI-30** — the drawable set did not drift. At the slash pass that
    /// settles `E`, the set rebuilt from the records at tip and the two
    /// bond journals digests to `archival_drawable_digest[E]`
    /// (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §9.5 check 2), the rebuild reads
    /// inside the journals' floor, and every journal row is one the records
    /// can have been left by. Observed by the validator, which derives the
    /// set (`ARW-Q1`), and arriving through `refuse_corrupt`. A mismatch is
    /// [`DrawableFault::Drift`]. A set that cannot be built, at the open or
    /// by the settlement's walk back, is [`DrawableFault::NotBuilt`] of the
    /// validator's [`DrawableEpochFault`](shekyl_chain_rules::DrawableEpochFault),
    /// including a digest recorded for an epoch the view has not opened.
    /// Never a verdict on the block: the block is not invalid, this node
    /// cannot settle the epoch.
    DrawableSetNotSound {
        /// The epoch whose drawable set was being built or checked.
        epoch: shekyl_types::SettlementEpoch,
        /// What was observed.
        observed: DrawableFault,
    },
    /// **SI-32** — a per-epoch table is read only where it is kept
    /// (`ARCHIVAL_SETTLEMENT_WRITER.md` §17, `SO-D12h`). Each read of
    /// `archival_sigma_work`, `archival_budget`,
    /// `archival_settlement`, `archival_issued_draw`,
    /// `archival_issued_digest`, `archival_drawable_digest`,
    /// `archival_slash_applied` and `archival_r_market` takes its family's
    /// floor from the caller (`shekyl_chain_rules::EpochFloor`, a consensus
    /// expression the store compares and does not source) and refuses an
    /// epoch below it rather than answer "absent": absent is *never
    /// written*, and a row below the floor may have been written and
    /// retired. Every reader asks inside its family by construction — a
    /// claim's epochs are checked against the claim window (CEN-J25's,
    /// ahead of CEN-J23) before any read — so a hit is a mis-composed schedule, never data. Fatal,
    /// never a verdict on the block.
    EpochReadBelowFloor {
        /// The table the read was of.
        table: &'static str,
        /// The epoch asked for.
        asked: shekyl_types::SettlementEpoch,
        /// The lowest retained epoch of the table's family.
        floor: shekyl_types::SettlementEpoch,
    },
    /// **SI-33** — `archival_block_draws` holds one row per connected
    /// height (`SO-D12` increment 3). A second insert of the height is a
    /// rewrite. A count the rules could not record arrives as
    /// [`DrawRowFault::Count`]. Fatal, never a verdict on the block.
    BlockDrawsNotSingular {
        /// The height whose row was being written.
        height: shekyl_types::BlockHeight,
        /// Which half failed.
        observed: DrawRowFault,
    },
    /// **SI-34** — the draw-family rows are read only where they are kept.
    /// `archival_block_draws` and `archival_support_block` share
    /// [`shekyl_chain_rules::BlockDrawsFloor`], a consensus expression the
    /// store compares and does not source. Absent is *never written*; a
    /// row below the floor may have been written and retired. Fatal, never
    /// a verdict on the block.
    BlockDrawsReadBelowFloor {
        /// The height asked for.
        asked: shekyl_types::BlockHeight,
        /// The first height still retained.
        floor: shekyl_types::BlockHeight,
    },
    /// **SI-35** — the admission view reads `D` from the connect's memo,
    /// under the opening block's hash. A miss is not a rebuild and not an
    /// absent set: admission's filing step (`remember_window_epochs`) filed
    /// every epoch a section inside `W₂` can name before the verdict. Fatal,
    /// never a verdict on the block.
    DrawableMemoMiss {
        /// The epoch the view was asked for.
        epoch: shekyl_types::SettlementEpoch,
    },
    /// **SI-36** — admission writes each reveal once, and the shortfall
    /// reduction and the draw ordinal fit the row. A second reveal of `h`,
    /// a missing draw row, a reduction past `u32`, or an ordinal the
    /// issued-draw key cannot hold is this halt. Fatal, never a verdict
    /// on the block.
    AdmissionWrite {
        /// The height the write was about: the revealed block, or `h_incl`.
        height: shekyl_types::BlockHeight,
        /// Which check failed.
        observed: AdmissionWriteFault,
    },
    /// **SI-37** — `visibly_short` was asked for an index `D` does not
    /// contain. The verifier derives every index from `D`, so an honest
    /// admission does not ask this. It is not a memo miss: the set was
    /// there. Raised before any write. Fatal, never a verdict on the block.
    DrawableIndexPastSet {
        /// The height whose drawable set was indexed.
        height: shekyl_types::BlockHeight,
        /// The index the set does not contain.
        index: u64,
    },
    /// **SI-38** — a recorded block's coinbase extra does not yield exactly
    /// one draw commitment. Above the tip is an unanswered bundle, not this
    /// row. A parse failure, no `0x0C` field, or two of them is this halt.
    /// The all-zero commitment is a commitment: genesis publishes it.
    /// Fatal, never a verdict on the block.
    DrawCommitmentUnreadable {
        /// The recorded height whose extra was read.
        height: shekyl_types::BlockHeight,
    },
    /// **SI-39** — a pair's visible issued-draw count does not fit the `u32`
    /// the reduction counts. The count is not saturated, and it is not
    /// SI-36's reduction width. Fatal, never a verdict on the block.
    VisibleDrawCountPastWidth {
        /// The height the reduction was counted below.
        height: shekyl_types::BlockHeight,
    },
    /// **SI-40** — `archival_support_block` holds one seat row per
    /// connected height. A second insert is a rewrite. The row is the
    /// complete trees the block seated, in persona order; its length is how
    /// many support draws the block issued. A block that seated nobody has
    /// the empty row, [`shekyl_types::archival::SupportSeats::EMPTY`]. A
    /// missing row is a height the writer did not run for, and that absence
    /// is not the empty row. The row retires with the draw rows (SI-34).
    /// Fatal, never a verdict on the block.
    SupportBlockNotSingular {
        /// The height whose row was being written.
        height: shekyl_types::BlockHeight,
    },
    /// **SI-41** — every stored bundle body has a holder, and every queue
    /// entry's body is stored (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5). The
    /// holders are the queue, a main-chain block within the undo retention
    /// and an alternative block, derived from their rows
    /// (`bundle_holders.rs`). The open reconciles and reports what it
    /// dropped; after it, an entry without its body, an entry whose
    /// reference is for another block, or a rewrite of a height the queue
    /// does not hold is this halt. Not chain state, so it poisons the batch
    /// and leaves the writer live. Never a verdict on a block.
    BundleBodyHolder(BodyHolderFault),
    /// **SI-42** — the archival good is one unit (`PDM-Q6` item 1; `SB-Q2`).
    /// A 4-part transaction's prunable region (`txs_prunable[id]`) and its
    /// `pqc_auths` region (`txs_pqc_auths[id]`) are written together by
    /// `connect` and discarded together by the retention prune, which
    /// deletes both tables over one id range (`prune.rs`). A read that finds
    /// one held and the other not is this halt: it is neither §7.7 leg
    /// (iii)'s discarded state nor a recorded body, and no path writes it.
    /// Fatal, never a verdict on a block.
    ArchivalGoodHalfHeld {
        /// The storage id whose two regions disagree.
        id: crate::ids::TxStorageId,
        /// Which region is held; the other is not.
        held: HeldRegion,
    },
    /// **SI-43.** A block's support row is one step of the carry from the
    /// row before it: its seats and its `carry_after` both equal
    /// [`shekyl_chain_rules::support_step`] over the epoch snapshot, from
    /// the `carry_after` of `h − 1` (empty at an epoch's open) and the row
    /// and `revealed` of the block whose window closes at `h` (`SO-D12` S1,
    /// the switch's C5). The store's bundle view checks it when admission
    /// reads a roster, in three reads. A persona on only one side of the
    /// seats, or carried on only one side or owed a different count, is
    /// this halt. A carry at `h − 1` owing past `c` is this halt at
    /// `h − 1`. Raised before any write. Fatal, never a verdict on the
    /// block.
    SupportRowNotOneStep {
        /// The height whose row is not the step.
        height: shekyl_types::BlockHeight,
        /// The first persona, in persona order, the row and the step
        /// disagree on.
        persona: shekyl_types::PCanonicalId,
    },
}

/// The close row violated the unique placement of a shard (SI-44).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardPlacementFault {
    /// A second block tried to record the same close.
    Rewritten,
    /// A closed shard has no placement at or before the observed height.
    Unplaced {
        /// The shard in the closed prefix.
        shard: shekyl_types::ShardId,
        /// The parent height at which the prefix was observed.
        at: shekyl_types::BlockHeight,
    },
}

/// Which half of a half-held archival good is present (payload of
/// [`StoreInvariant::ArchivalGoodHalfHeld`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldRegion {
    /// `txs_prunable[id]` is present and `txs_pqc_auths[id]` is not, under
    /// a `txs_pqc_auth_hash` row that says the txid is 4-part.
    Prunable,
    /// `txs_pqc_auths[id]` is present and `txs_prunable[id]` is not.
    PqcAuths,
}

/// What an SI-41 check observed (payload of
/// [`StoreInvariant::BundleBodyHolder`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyHolderFault {
    /// A queue entry names a body the body store does not hold.
    EntryWithoutBody {
        /// The entry's block.
        h: shekyl_types::BlockHeight,
    },
    /// A queue entry's reference is for another block than its key.
    EntryNotItsHeight {
        /// The key the entry is stored under.
        h: shekyl_types::BlockHeight,
    },
    /// A rewrite named a height the queue does not hold. The single writer
    /// classified the row and then did not find it: the caller's picture of
    /// the queue and the table disagree.
    EntryAbsent {
        /// The height the rewrite named.
        h: shekyl_types::BlockHeight,
    },
}

/// What an SI-36 check observed (payload of [`StoreInvariant::AdmissionWrite`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionWriteFault {
    /// `revealed` was already set. A bundle reveals `h` once.
    AlreadyRevealed,
    /// The shortfall reduction does not fit in `issued_short`.
    ReductionPastWidth,
    /// The revealed block, or `h_incl`, has no draw row to update.
    RowAbsent,
    /// A draw's place in its bundle does not fit the issued-draw key.
    OrdinalPastWidth,
}

/// What an SI-33 check observed (payload of
/// [`StoreInvariant::BlockDrawsNotSingular`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawRowFault {
    /// A row is already recorded for the height the block connects at.
    Rewritten,
    /// The count could not be recorded. The validator names why.
    Count(shekyl_chain_rules::DrawCountFault),
}

/// What an SI-29 check observed (payload of
/// [`StoreInvariant::DrawableDigestNotSingular`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestFault {
    /// A digest is already recorded for the epoch the block opens: the
    /// epoch was opened twice.
    Rewritten,
    /// No digest is recorded for the epoch being settled.
    Missing,
}

/// What an SI-30 check observed (payload of
/// [`StoreInvariant::DrawableSetNotSound`]).
///
/// Drift is the digest comparison. Every other observation is the
/// validator's [`DrawableEpochFault`](shekyl_chain_rules::DrawableEpochFault),
/// carried rather than copied: a new reason the set cannot be built is
/// one arm there, and this payload gains none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawableFault {
    /// The rebuilt set's digest is not the recorded one: a Release
    /// pre-image, a slash-log row, a record or the digest changed after
    /// the epoch opened.
    Drift,
    /// The set could not be built: at the open, from the block's
    /// post-state, or at settlement, by the walk back. The reason is the
    /// validator's.
    NotBuilt(shekyl_chain_rules::DrawableEpochFault),
}

/// What an SI-25 check observed (payload of
/// [`StoreInvariant::SettlementNotSound`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementFault {
    /// The epoch's issued-draw rows do not fold to its digest: a row was
    /// lost, gained or changed after its draw was indexed, or the digest
    /// cell was.
    IndexDrift,
    /// The fold counted more passes for the pair than draws it selected.
    /// A defect of the fold, not a state a file can hold; halted on, never
    /// clamped.
    PassesExceedCounted {
        /// The persona of the pair.
        persona: shekyl_types::PCanonicalId,
        /// The shard of the pair.
        shard: shekyl_types::ShardId,
    },
    /// The support fold counted more passes for the tree than support
    /// draws it was issued. One row per tree, so the fault names the tree.
    /// A defect of the fold, not a state a file can hold.
    SupportPassesExceedCounted {
        /// The tree.
        persona: shekyl_types::PCanonicalId,
    },
    /// The emission gather found a member with more Served rows at the
    /// epoch than a holdings descriptor names, so no
    /// `archival_market_member` row can hold its count (CVP-D2). Not a
    /// state a chain can reach: the rows changed under the pass.
    ServedPastHoldings {
        /// The member.
        persona: shekyl_types::PCanonicalId,
        /// How many Served rows it has at the epoch.
        served: u64,
    },
    /// The emission gather's members' work does not sum to a `u64`, so no
    /// `archival_sigma_work` row can hold it (CVP-D1). Refused, never
    /// clamped.
    SigmaWorkOverflow,
    /// A settled member's Served rows disagree with its recorded count.
    MemberCountMismatch {
        persona: shekyl_types::PCanonicalId,
        expected: shekyl_types::archival::ServedCount,
        actual: usize,
    },
    /// A member's settled shard must have a positive market count.
    MemberMarketInvalid {
        shard: shekyl_types::ShardId,
        observed: Option<shekyl_types::archival::RMarket>,
    },
    /// A member row survived without its epoch's frozen budget and work.
    MemberEpochUnsettled { persona: shekyl_types::PCanonicalId },
    /// The slash pass wrote total work without the preceding close's budget.
    SettledWithoutBudget,
    /// A member is recorded for an epoch outside its schedule's height domain.
    UnplaceableMemberEpoch,
    /// The stored facts cannot form a valid priced member view.
    InvalidMemberView {
        persona: shekyl_types::PCanonicalId,
        cause: shekyl_archival_retention::EpochViewError,
    },
    /// The settlement beacon's block is not recorded strictly below the
    /// connecting height. The slash grace puts it there on every schedule
    /// that has a response window; a re-pin that does not is this halt,
    /// not an empty settlement.
    BeaconNotRecorded,
    /// `archival_settlement` already holds a row for the pair in this
    /// epoch: the epoch was settled twice.
    AlreadySettled {
        /// The persona of the pair.
        persona: shekyl_types::PCanonicalId,
        /// The shard of the pair.
        shard: shekyl_types::ShardId,
    },
    /// `archival_support_settlement` already holds a row for the tree in
    /// this epoch.
    SupportAlreadySettled {
        /// The tree.
        persona: shekyl_types::PCanonicalId,
    },
}

/// What an SI-18 write observed (payload of
/// [`StoreInvariant::LeafCountNotAdvanced`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafCountFault {
    /// `curve_tree_leaf_counts[h + 1]` already holds a row.
    SuccessorPresent,
    /// `curve_tree_leaf_counts[h]` (`0` by definition at `h = 0`) is not
    /// the summary's leaf count the connect of `h` starts from.
    PredecessorDisagrees {
        /// The count the row at `h` records.
        recorded: u64,
        /// The count `curve_tree_meta` holds.
        summary: u64,
    },
}

/// What an SI-23 write observed (payload of
/// [`StoreInvariant::AccruingNotSingular`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccrualFault {
    /// `archival_budget_accruing` holds a row keyed by `epoch`, which is
    /// not the open epoch the writer is accruing into: a close that did not
    /// delete its row, or a re-key.
    StaleRow {
        /// The epoch the stale row is keyed by.
        epoch: shekyl_types::SettlementEpoch,
    },
    /// The close of `E` found no `archival_budget_accruing[E]` to delete:
    /// the epoch closed without having accrued.
    AbsentAtClose,
}

/// What an SI-22 write observed (payload of
/// [`StoreInvariant::SlashLogNotDense`]).
///
/// Density and a repeated applied key are different facts. One variant
/// keeps the register's row; the payload says which table the display
/// names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlashFault {
    /// `archival_slash_log` at this height is not `(h, 0) … (h, n−1)`:
    /// a row was already there, or `(h, seq)` was present at the append.
    NotDense,
    /// `archival_slash_applied` already holds this `(persona, shard, epoch)`.
    AlreadyApplied {
        /// The persona the key names.
        persona: shekyl_types::PCanonicalId,
        /// The shard the key names.
        shard: shekyl_types::ShardId,
        /// The epoch the key names.
        epoch: shekyl_types::SettlementEpoch,
    },
}

/// Where an SI-5 rebuild first disagrees with the stored tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeFault {
    /// The chunk rebuilt at `layer` (`0` is the leaf chunk) is not the
    /// stored last chunk of that layer.
    Chunk { layer: u8 },
    /// Every stored last chunk matched its rebuild, and the rebuilt top is
    /// not the live root.
    Root,
}

/// What an SI-11 observation was. A length comparison does not know which
/// position is missing, and a walk knows the position and not the table's
/// length. The writer has two more, and neither of them is a length: the
/// verdict's starting count against the summary, and a position the append
/// found already occupied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafDensity {
    /// `curve_tree_meta`'s `leaf_count` is not `curve_tree_leaves`' length.
    /// `count` is the summary; `rows` is the table.
    Length { count: u64, rows: u64 },
    /// `position` is inside `[0, leaf_count)` and the leaf table has no row
    /// there. This is the first such position in the range the walk was
    /// asked for.
    Hole { position: u64 },
    /// The growth continues a tree of `from` leaves; the summary holds
    /// `summary`. The writer observed this before appending.
    NotContinued { from: u64, summary: u64 },
    /// A position the drain is about to write already holds a leaf. The
    /// insert-once handle does not know which key.
    Occupied,
}

impl StoreInvariant {
    /// The register row this invariant is, as the `n` of `SI-n`.
    #[must_use]
    pub const fn row(&self) -> u32 {
        match self {
            Self::KeyImageNotFresh => 1,
            Self::TipMismatch => 2,
            Self::TxHashNotFresh => 3,
            Self::RootRewritten => 4,
            Self::RightEdgeDiverged { .. } => 5,
            Self::DemotedBlockRefused { .. } => 27,
            Self::UndoLogIncoherent { .. } => 6,
            Self::WorkNotIncreasing { .. } => 10,
            Self::LeavesNotDense { .. } => 11,
            Self::SummaryRootDiverged => 12,
            Self::CellCorrupt { .. } => 7,
            Self::FoldOverflow { .. } => 8,
            Self::FoldNotMonotone { .. } => 13,
            Self::IdNotFresh => 9,
            Self::PositionMapsNotBijective => 17,
            Self::LeafCountNotAdvanced { .. } => 18,
            Self::BondRecordNotFresh => 19,
            Self::BondRecordAbsent => 20,
            Self::EpochCloseRewritten { .. } => 21,
            Self::ShardPlacement(_) => 44,
            Self::SlashLogNotDense { .. } => 22,
            Self::AccruingNotSingular { .. } => 23,
            Self::ArchivalLengthsDisagree { .. } => 24,
            Self::SettlementNotSound { .. } => 25,
            Self::SlashLogReadBelowFloor { .. } => 26,
            Self::ReleaseJournalReadBelowFloor { .. } => 28,
            Self::DrawableDigestNotSingular { .. } => 29,
            Self::DrawableSetNotSound { .. } => 30,
            Self::EpochReadBelowFloor { .. } => 32,
            Self::BlockDrawsNotSingular { .. } => 33,
            Self::BlockDrawsReadBelowFloor { .. } => 34,
            Self::DrawableMemoMiss { .. } => 35,
            Self::AdmissionWrite { .. } => 36,
            Self::DrawableIndexPastSet { .. } => 37,
            Self::DrawCommitmentUnreadable { .. } => 38,
            Self::VisibleDrawCountPastWidth { .. } => 39,
            Self::SupportBlockNotSingular { .. } => 40,
            Self::BundleBodyHolder(_) => 41,
            Self::ArchivalGoodHalfHeld { .. } => 42,
            Self::SupportRowNotOneStep { .. } => 43,
        }
    }
}

impl core::fmt::Display for StoreInvariant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SI-{} violated: ", self.row())?;
        match self {
            Self::KeyImageNotFresh => f.write_str(
                "a key image handed to connect is already in spent_keys; the validator admitted \
                 a double spend",
            ),
            Self::TipMismatch => f.write_str(
                "the connecting block's parent is not the recorded tip, or its height is already \
                 recorded",
            ),
            Self::TxHashNotFresh => f.write_str(
                "a transaction hash handed to connect is already in tx_indices; the validator \
                 admitted a duplicate",
            ),
            Self::RootRewritten => f.write_str(
                "the curve-tree root at the connecting height is already recorded; a root is \
                 written exactly once",
            ),
            Self::FoldOverflow { cell } => write!(
                f,
                "the `{cell}` fold overflowed u64; a fold never saturates and never mints"
            ),
            Self::IdNotFresh => f.write_str(
                "a store-derived id (tx_id / output_id / amount_index) names an occupied slot; \
                 the table's count and its keys disagree",
            ),
            Self::WorkNotIncreasing { height } => write!(
                f,
                "recorded cumulative work does not increase at height {height}; the validator \
                 read a store whose block_info rows contradict CEN-D4/D6, rebuild from the \
                 block corpus"
            ),
            Self::FoldNotMonotone { cell, height } => write!(
                f,
                "the `{cell}` fold decreases at height {height}; a prefix sum the store only \
                 adds to went backwards — the validator read a store that does not hold what it \
                 claims, rebuild from the block corpus"
            ),
            Self::UndoLogIncoherent { height, fault } => write!(
                f,
                "undo log at height {height}: {fault}; the journal no longer describes the \
                 tables, rebuild from the block corpus"
            ),
            Self::LeavesNotDense { observed } => match observed {
                LeafDensity::Length { count, rows } => write!(
                    f,
                    "curve_tree_leaves has {rows} rows and the summary's leaf count is {count}; \
                     the summary and the leaf table disagree, rebuild from the block corpus"
                ),
                LeafDensity::Hole { position } => write!(
                    f,
                    "curve_tree_leaves has no row at position {position}; the summary's leaf \
                     count includes that position, rebuild from the block corpus"
                ),
                LeafDensity::NotContinued { from, summary } => write!(
                    f,
                    "the drain continues a tree of {from} leaves but curve_tree_meta holds \
                     {summary}; the growth does not continue the tree the store holds, rebuild \
                     from the block corpus"
                ),
                LeafDensity::Occupied => f.write_str(
                    "a leaf position the drain is writing already holds a row; the append would \
                     overlap the dense range, rebuild from the block corpus",
                ),
            },
            Self::RightEdgeDiverged { observed } => match observed {
                EdgeFault::Chunk { layer } => write!(
                    f,
                    "after a pop, curve_tree_layers' last chunk at layer {layer} is not the chunk \
                     its stored children rebuild to; a pre-image was journaled wrong, rebuild from \
                     the block corpus"
                ),
                EdgeFault::Root => f.write_str(
                    "after a pop, the tree's rebuilt top is not the live root at \
                     curve_tree_roots[tip + 1]; rebuild from the block corpus",
                ),
            },
            Self::DemotedBlockRefused { height } => write!(
                f,
                "the recorded block at height {height} fails the cheap tier over the chain below \
                 it; the store holds a chain that fails its own rules, rebuild from the block corpus"
            ),
            Self::SummaryRootDiverged => f.write_str(
                "the grown curve_tree_meta root is not the live root at curve_tree_roots[tip + 1]; \
                 the summary and the recorded root disagree, rebuild from the block corpus",
            ),
            Self::PositionMapsNotBijective => f.write_str(
                "output_to_leaf / leaf_to_output would stop being inverse bijections: a drained \
                 output or a leaf position is already mapped",
            ),
            Self::LeafCountNotAdvanced { observed } => match observed {
                LeafCountFault::SuccessorPresent => f.write_str(
                    "curve_tree_leaf_counts already holds a row at the connecting height's \
                     successor; the count is written once per connect",
                ),
                LeafCountFault::PredecessorDisagrees { recorded, summary } => write!(
                    f,
                    "curve_tree_leaf_counts records {recorded} going into the connecting height but \
                     curve_tree_meta holds {summary}; the per-height counts no longer chain to the \
                     tree, rebuild from the block corpus"
                ),
            },
            Self::BondRecordNotFresh => f.write_str(
                "archival_bond already holds a record for the persona a JoinMarket is inserting; \
                 a join was re-run past the validator",
            ),
            Self::BondRecordAbsent => f.write_str(
                "an Update of archival_bond names a persona the table does not hold; the \
                 replace was refused before any journal entry",
            ),
            Self::ShardPlacement(ShardPlacementFault::Unplaced { shard, at }) => write!(f, "shard {shard} has no close row at or before {at} (SI-44)"),
            Self::ShardPlacement(ShardPlacementFault::Rewritten) => f.write_str(
                "archival_shard_close already holds a close for a shard this block's archival \
                 fold closed; a shard closes once, rebuild from the block corpus",
            ),
            Self::EpochCloseRewritten { epoch } => write!(
                f,
                "settlement epoch {epoch} already has one of its frozen rows (archival_budget \
                 from the close, archival_sigma_work / archival_r_market / \
                 archival_market_member from the slash pass); each is written once"
            ),
            Self::SlashLogNotDense { height, observed } => match observed {
                SlashFault::NotDense => write!(
                    f,
                    "archival_slash_log's rows at height {height} would not be (h, 0) … (h, n−1); \
                     the scheduler wrote out of order"
                ),
                SlashFault::AlreadyApplied {
                    persona,
                    shard,
                    epoch,
                } => write!(
                    f,
                    "archival_slash_applied already holds ({persona}, {shard}, {epoch}) at height \
                     {height}; a slash was applied twice"
                ),
            },
            Self::AccruingNotSingular { observed } => match observed {
                AccrualFault::StaleRow { epoch } => write!(
                    f,
                    "archival_budget_accruing holds a row for epoch {epoch}, which is not the \
                     open epoch; a close did not delete its accumulator, rebuild from the block \
                     corpus"
                ),
                AccrualFault::AbsentAtClose => f.write_str(
                    "the epoch close found no archival_budget_accruing row to delete; the epoch \
                     closed without having accrued, rebuild from the block corpus",
                ),
            },
            Self::ArchivalLengthsDisagree { height, rows, cell } => write!(
                f,
                "block {height}'s txs_archival_len rows sum to {rows} from its parent's \
                 cumulative_archival_len, but its own cell records {cell}; the shard boundaries \
                 cannot be placed, rebuild from the block corpus"
            ),
            Self::SettlementNotSound { epoch, observed } => match observed {
                SettlementFault::IndexDrift => write!(
                    f,
                    "archival_issued_draw's rows for epoch {epoch} do not fold to \
                     archival_issued_digest; the index settlement reads is not the one that \
                     was written, rebuild from the block corpus"
                ),
                SettlementFault::PassesExceedCounted { persona, shard } => write!(
                    f,
                    "settling ({persona}, {shard}) for epoch {epoch} counted more passes than \
                     draws selected; the settlement fold is defective"
                ),
                SettlementFault::SupportPassesExceedCounted { persona } => write!(
                    f,
                    "settling complete tree {persona} for epoch {epoch} counted more passes \
                     than support draws issued; the settlement fold is defective"
                ),
                SettlementFault::MemberCountMismatch { persona, expected, actual } => write!(f, "member {persona} at epoch {epoch} has {actual} Served rows, expected {}", expected.get()),
                SettlementFault::MemberMarketInvalid { shard, observed } => write!(f, "member shard {shard} at epoch {epoch} has invalid market count {observed:?}"),
                SettlementFault::MemberEpochUnsettled { persona } => write!(f, "member {persona} at epoch {epoch} has no frozen epoch facts"),
                SettlementFault::SettledWithoutBudget => write!(f, "settled epoch {epoch} has no frozen budget"),
                SettlementFault::UnplaceableMemberEpoch => write!(f, "recorded member epoch {epoch} has no closing height"),
                SettlementFault::InvalidMemberView { persona, cause } => write!(f, "stored member view for {persona} at epoch {epoch}: {cause}"),
                SettlementFault::ServedPastHoldings { persona, served } => write!(
                    f,
                    "member {persona} has {served} Served rows at epoch {epoch}, more than a \
                     holdings descriptor names; the rows changed under the pass"
                ),
                SettlementFault::SigmaWorkOverflow => write!(
                    f,
                    "the members' work at epoch {epoch} does not sum to a u64"
                ),
                SettlementFault::BeaconNotRecorded => write!(
                    f,
                    "the settlement beacon of epoch {epoch} is not recorded strictly below \
                     the connecting height; this node cannot settle the epoch"
                ),
                SettlementFault::AlreadySettled { persona, shard } => write!(
                    f,
                    "archival_settlement already holds ({persona}, {shard}, {epoch}); an epoch \
                     settles once"
                ),
                SettlementFault::SupportAlreadySettled { persona } => write!(
                    f,
                    "archival_support_settlement already holds ({persona}, {epoch}); a tree \
                     settles once"
                ),
            },
            Self::SlashLogReadBelowFloor { asked, floor } => write!(
                f,
                "archival_slash_log was asked for rows strictly above {asked} while rows below \
                 {floor} may be retired; the slash pass reads outside the window its own rule \
                 set keeps — the schedule is mis-composed, not the data"
            ),
            Self::ReleaseJournalReadBelowFloor { asked, floor } => write!(
                f,
                "archival_release_journal was asked for rows strictly above {asked} while rows \
                 below {floor} may be retired; the drawable set's rebuild reads outside the \
                 window its own rule set keeps — the schedule is mis-composed, not the data"
            ),
            Self::DrawableDigestNotSingular { epoch, observed } => match observed {
                DigestFault::Rewritten => write!(
                    f,
                    "archival_drawable_digest already holds a digest for epoch {epoch}; an epoch \
                     opens once"
                ),
                DigestFault::Missing => write!(
                    f,
                    "archival_drawable_digest holds no digest for epoch {epoch}, which is \
                     settling; every open writes one, rebuild from the block corpus"
                ),
            },
            Self::DrawableSetNotSound { epoch, observed } => match observed {
                DrawableFault::Drift => write!(
                    f,
                    "the drawable set of epoch {epoch} rebuilt from the bond journals does not \
                     digest to archival_drawable_digest; the set its draws were resolved against \
                     is not the one the journals describe, rebuild from the block corpus"
                ),
                DrawableFault::NotBuilt(why) => write!(
                    f,
                    "the drawable set of epoch {epoch} cannot be built ({why}); rebuild from \
                     the block corpus"
                ),
            },
            Self::EpochReadBelowFloor {
                table,
                asked,
                floor,
            } => write!(
                f,
                "{table} was asked for settlement epoch {asked} while rows below {floor} may be \
                 retired; a reader asked outside the window its own rule set keeps — the \
                 schedule is mis-composed, not the data"
            ),
            Self::BlockDrawsNotSingular { height, observed } => match observed {
                DrawRowFault::Rewritten => write!(
                    f,
                    "archival_block_draws already holds height {height}; a block records its \
                     draw count once"
                ),
                DrawRowFault::Count(why) => write!(
                    f,
                    "the draw count at height {height} cannot be recorded ({why}); rebuild from \
                     the block corpus"
                ),
            },
            Self::AdmissionWrite { height, observed } => match observed {
                AdmissionWriteFault::AlreadyRevealed => write!(
                    f,
                    "archival_block_draws at height {height} is already revealed; a bundle \
                     reveals a block's seed once"
                ),
                AdmissionWriteFault::ReductionPastWidth => write!(
                    f,
                    "the shortfall reduction at height {height} does not fit issued_short"
                ),
                AdmissionWriteFault::RowAbsent => write!(
                    f,
                    "admission was asked to update the draw row at height {height}, and that \
                     row was never written"
                ),
                AdmissionWriteFault::OrdinalPastWidth => write!(
                    f,
                    "a draw ordinal at height {height} does not fit the issued-draw key"
                ),
            },
            Self::DrawableIndexPastSet { height, index } => write!(
                f,
                "visibly_short at height {height} was asked for index {index}, which the \
                 drawable set does not contain"
            ),
            Self::DrawCommitmentUnreadable { height } => write!(
                f,
                "the block at height {height} is recorded and its coinbase extra does not \
                 yield exactly one draw commitment"
            ),
            Self::VisibleDrawCountPastWidth { height } => write!(
                f,
                "a pair's visible issued draws at height {height} do not fit the u32 the \
                 reduction counts"
            ),
            Self::SupportBlockNotSingular { height } => write!(
                f,
                "archival_support_block already holds height {height}; a block records its \
                 support seats once"
            ),
            Self::BundleBodyHolder(BodyHolderFault::EntryWithoutBody { h }) => write!(
                f,
                "the bundle queue's entry for height {h} names a body the body store does not \
                 hold; an entry and its body are written together"
            ),
            Self::BundleBodyHolder(BodyHolderFault::EntryNotItsHeight { h }) => write!(
                f,
                "the bundle queue's entry under height {h} is a reference for another block"
            ),
            Self::BundleBodyHolder(BodyHolderFault::EntryAbsent { h }) => write!(
                f,
                "the bundle queue has no entry at height {h}; a rewrite names a row the table does not hold"
            ),
            Self::ArchivalGoodHalfHeld { id, held } => {
                let (held, missing) = match held {
                    HeldRegion::Prunable => ("txs_prunable", "txs_pqc_auths"),
                    HeldRegion::PqcAuths => ("txs_pqc_auths", "txs_prunable"),
                };
                write!(
                    f,
                    "transaction {id} holds its {held} region and not its {missing} region; the \
                     archival good is one unit, held or discarded together"
                )
            }
            Self::SupportRowNotOneStep { height, persona } => write!(
                f,
                "the support row at height {height} is not one step of the carry: the row and \
                 the step disagree on {persona:?}"
            ),
            Self::DrawableMemoMiss { epoch } => write!(
                f,
                "the admission view has no drawable set for epoch {epoch} under the opening \
                 block's hash; admission files that set before it judges a bundle"
            ),
            Self::BlockDrawsReadBelowFloor { asked, floor } => write!(
                f,
                "archival_block_draws and archival_support_block were asked for height {asked} \
                 while rows below {floor} may be retired; a reader asked outside the window its \
                 own rule set keeps — the schedule is mis-composed, not the data"
            ),
            Self::CellCorrupt { key, fault } => write!(
                f,
                "typed cell `{key}` is {fault}; the file was modified outside this crate, \
                 rebuild from the block corpus"
            ),
        }
    }
}

impl core::error::Error for StoreInvariant {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::CellCorrupt {
                fault: CellFault::Undecodable(e),
                ..
            } => Some(e),
            Self::CellCorrupt {
                fault: CellFault::Absent | CellFault::OutsideDomain { .. },
                ..
            }
            | Self::KeyImageNotFresh
            | Self::WorkNotIncreasing { .. }
            | Self::FoldNotMonotone { .. }
            | Self::TipMismatch
            | Self::TxHashNotFresh
            | Self::RootRewritten
            | Self::FoldOverflow { .. }
            | Self::IdNotFresh
            | Self::LeavesNotDense { .. }
            | Self::SummaryRootDiverged
            | Self::RightEdgeDiverged { .. }
            | Self::DemotedBlockRefused { .. }
            | Self::PositionMapsNotBijective
            | Self::LeafCountNotAdvanced { .. }
            | Self::BondRecordNotFresh
            | Self::BondRecordAbsent
            | Self::EpochCloseRewritten { .. }
            | Self::ShardPlacement(_)
            | Self::SlashLogNotDense { .. }
            | Self::AccruingNotSingular { .. }
            | Self::ArchivalLengthsDisagree { .. }
            | Self::SettlementNotSound { .. }
            | Self::SlashLogReadBelowFloor { .. }
            | Self::ReleaseJournalReadBelowFloor { .. }
            | Self::DrawableDigestNotSingular { .. }
            | Self::DrawableSetNotSound { .. }
            | Self::EpochReadBelowFloor { .. }
            | Self::BlockDrawsNotSingular { .. }
            | Self::BlockDrawsReadBelowFloor { .. }
            | Self::DrawableMemoMiss { .. }
            | Self::AdmissionWrite { .. }
            | Self::DrawableIndexPastSet { .. }
            | Self::DrawCommitmentUnreadable { .. }
            | Self::VisibleDrawCountPastWidth { .. }
            | Self::SupportBlockNotSingular { .. }
            | Self::BundleBodyHolder(_)
            | Self::ArchivalGoodHalfHeld { .. }
            | Self::SupportRowNotOneStep { .. }
            | Self::UndoLogIncoherent { .. } => None,
        }
    }
}

/// How the undo log and the tables disagreed (SI-6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoFault {
    /// Sealing this height's journal found a row already recorded there.
    RowAlreadyRecorded,
    /// `pop` found the journal's top row at `top`, not at the tip.
    TopIsNotTip {
        /// The height of the journal's highest row.
        top: u64,
    },
    /// `pop` found a block recorded at the tip, the tip at or above the
    /// persisted `undo_log_floor`, and **no** journal row for it. The
    /// retention prune keeps every row from the floor to the tip, so this
    /// is a journal that does not describe its tables, not a retention
    /// limit (below the floor is `StoreCannot::PopBelowFloor`).
    NoRowForTip,
    /// The journal's lowest row is at `first`, but the persisted
    /// `undo_log_floor` says `floor`. The cell and the table record the
    /// same fact — rows are contiguous from the floor to the tip — and the
    /// cell is kept because the table cannot name the floor once every
    /// retained row has been popped (SPR-4); whenever the table is
    /// non-empty the two must agree, and this is the check that can fail
    /// (rule 16). Checked at `pop` and at every boundary after rows are
    /// retired.
    FloorMismatch {
        /// The journal's lowest key.
        first: u64,
        /// The persisted floor.
        floor: u64,
    },
    /// Replaying entry `index` (in write order) found its target key or
    /// member not in the state the entry left it in — absent where the
    /// entry inserted, or, for a restore, absent where it replaced.
    EntryNotReversible {
        /// Position of the entry in the row, in write order.
        index: u32,
    },
    /// Replaying entry `index` found its key present but holding a value
    /// whose post-image digest is not the one the journaled write left —
    /// something wrote around the journal, or the file is corrupt. Found
    /// after the inverse displaced the value, inside the poisoned
    /// transaction, so nothing lands.
    PostImageMismatch {
        /// Position of the entry in the row, in write order.
        index: u32,
    },
}

impl core::fmt::Display for UndoFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RowAlreadyRecorded => {
                f.write_str("a journal row is already recorded for this height")
            }
            Self::TopIsNotTip { top } => write!(
                f,
                "the journal's top row is at height {top}, not at the tip"
            ),
            Self::NoRowForTip => f.write_str(
                "a block is recorded at the tip, inside the undo retention, but the journal has \
                 no row for it",
            ),
            Self::FloorMismatch { first, floor } => write!(
                f,
                "the journal's lowest row is at height {first} but the persisted undo floor is \
                 {floor}"
            ),
            Self::EntryNotReversible { index } => write!(
                f,
                "entry {index} cannot be reversed: its target is not in the state the entry left"
            ),
            Self::PostImageMismatch { index } => write!(
                f,
                "entry {index} cannot be reversed: the value under its key is not the one the journaled write left"
            ),
        }
    }
}

/// What is wrong with a typed cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellFault {
    /// The cell is not in the table.
    Absent,
    /// The cell's bytes are not an encoding of its value type.
    Undecodable(CodecError),
    /// The cell decoded, and the value is outside the domain its reader
    /// can price. `at` is the height of that row. A codec reason is
    /// `'static`, so it cannot carry the height, and the batch's
    /// connecting height is the block being connected — a window read can
    /// fault an earlier row.
    OutsideDomain {
        /// Height of the row, raw.
        at: u64,
        /// Which value left its domain, in the codec's vocabulary.
        codec: &'static str,
        /// Why the value is outside the domain.
        reason: &'static str,
    },
}

impl core::fmt::Display for CellFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Absent => f.write_str("absent"),
            Self::Undecodable(e) => write!(f, "undecodable ({e})"),
            Self::OutsideDomain { at, codec, reason } => {
                write!(f, "outside its domain at height {at} ({codec}: {reason})")
            }
        }
    }
}
