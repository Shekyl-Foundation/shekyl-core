// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One driver for a scenario chain, and the reads a pop is held to.
//!
//! [`Driven`] connects a block. In [`Recording::Straight`] that is the
//! scenario's own connect. In [`Recording::RoundTrip`] the block is then
//! popped and connected again, and the store is read at each step: the
//! archival snapshot, the logical-state digest, and every table as stored
//! bytes. A straight prefix — the proof fill, the walk up to a join — is
//! connected before [`Driven::round_trip_from_here`], so the fill is not
//! round-tripped.
//!
//! The pop equals its parent, except where a connect wrote something a pop
//! must not put back. Which exception applies is [`PopKind`]: one rule per
//! table, chosen once.
//!
//! On a pruning boundary the retired tables and archival families keep the
//! prune ([`shared_rows`]): the keys the parent and the connect share, at
//! the connect's value. A row the connect deleted stays deleted, a row the
//! connect rewrote keeps the rewrite, and a row the connect added is gone.
//! A pop that restores a pruned row fails that predicate even when it
//! equals the parent, which is why a retired family is checked whether or
//! not the snapshot diff reports it.
//!
//! A connect also sweeps, at every height, the bundle bodies past the undo
//! retention. Those keep the same prune on every pop.
//!
//! The own-bundle marks are their own rule ([`pop_keeps_the_marks`]). The
//! sweep is the prune, and then the pop does what `pop.rs` writes itself:
//! it drops the mark at the popped height, and it advances the residence
//! of each own bundle it returned to the queue. The reconnect keeps both
//! writes. A residence a pop advanced does not move back, and a mark the
//! pop dropped does not reappear. Every other table, and the digest,
//! compare exactly on a reconnect.
//!
//! The `properties` table is not a retired table: it holds chain-state
//! cells (`total_burned`, `archival_last_slash_epoch`) that a pop restores
//! like any other row. The boundary batch writes one cell there, the
//! `undo_log_floor`, and never lowers it (`shekyl-chain-store`
//! `store/prune.rs`, `retire_undo_rows`): the connect deleted the undo rows
//! below it, and the journal's first key must equal the floor
//! (`DRS_E1_SPRUNE.md` SPR-4). So after a boundary pop that one cell is the
//! connect's, present or absent alike, and every other cell is the parent's.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_archival_retention::FAILURE_WINDOW_M;
use shekyl_chain_store::archival_snapshot::{ArchivalSnapshot, SnapshotFamily};
use shekyl_chain_store::codec::{
    Canonical, FiledMark, PropertyCell, QueuedBundle, UndoLogFloorCell,
};
use shekyl_chain_store::store::RawRows;
use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_crypto_pq::TxKey;
use shekyl_harness_spender::{Owner, Spender};
use shekyl_types::{BlockCount, BlockHeight};
use shekyl_wire::Transaction;

use crate::connector::{ArchivalState, Rewound};
use crate::emission_assembly::{assemble_emission_claim_drawing, ClaimTerms, EmissionSeeds};
use crate::priced::{assert_priced, fee_at, SIZING_FEE};
use crate::scenario::{
    FreeHash, ListingFault, Mined, NextBlock, PoolPassage, Scenario, StepOutcome,
};
use shekyl_chain_rules::SettlementSchedule;

/// The tables a pruning boundary's batch retires rows from.
const RETIRED_AT_A_BOUNDARY: &[&str] = &[
    "txs_prunable",
    "txs_pqc_auths",
    "undo_log",
    "archival_slash_log",
    "archival_release_journal",
    "archival_block_draws",
    "archival_support_block",
    "archival_sigma_work",
    "archival_budget",
    "archival_settlement",
    "archival_support_settlement",
    "archival_issued_draw",
    "archival_support_issued",
    "archival_issued_digest",
    "archival_drawable_digest",
    "archival_slash_applied",
    "archival_r_market",
];

/// Bundle bodies a connect releases once their block passes the undo
/// retention (`bundle_holders.rs`). Not chain state, so every pop keeps
/// the prune ([`pop_keeps_the_prune`]), not only a boundary's. The
/// own-bundle marks are not in this list: a pop writes them itself
/// ([`PopKind::Marks`]).
const SWEPT_AT_A_CONNECT: &[&str] = &[BUNDLE_BODY];

/// The bundle bodies (`bundle_queue.rs`).
const BUNDLE_BODY: &str = "archival_bundle_body";

/// This node's own-bundle marks (`bundle_queue.rs`, "This node's own
/// bundles"): each a bundle's hash and the residence of the queue it is in.
const BUNDLE_FILED: &str = "archival_bundle_filed";

/// The bundle queue, which a pop returns the popped block's bundles to.
const BUNDLE_QUEUE: &str = "archival_bundle_queue";

/// The archival families those tables carry.
const FAMILIES_RETIRED_AT_A_BOUNDARY: &[SnapshotFamily] = &[
    SnapshotFamily::SigmaWork,
    SnapshotFamily::Budget,
    SnapshotFamily::RMarket,
    SnapshotFamily::SlashLog,
    SnapshotFamily::SlashApplied,
];

/// Misses the levered slash waits for: [`FAILURE_WINDOW_M`].
pub fn failure_window_epochs() -> u64 {
    u64::from(FAILURE_WINDOW_M)
}

/// Whether the block at `height` runs the boundary batch under `schedule`:
/// `E·SEB` with `E ≥ 2`.
pub fn is_pruning_boundary(height: BlockHeight, schedule: SettlementSchedule) -> bool {
    let h = height.to_raw();
    let seb = schedule.blocks().get();
    h.is_multiple_of(seb) && h >= 2 * seb
}

/// One table as stored bytes, keyed for lookup.
type RowMap = BTreeMap<Vec<u8>, Vec<u8>>;

/// The rows a pruned table keeps: keys `parent` and `connected` share,
/// each at `connected`'s value.
///
/// A key only the connect added is absent. A key the connect deleted is
/// absent. A key the connect rewrote keeps the rewrite.
fn shared_rows(parent: &RowMap, connected: &RowMap) -> RowMap {
    parent
        .keys()
        .filter_map(|key| connected.get(key).map(|value| (key.clone(), value.clone())))
        .collect()
}

/// The pop of a retired or swept table ([`shared_rows`]).
///
/// Restoring the parent's value, or dropping a key the connect left
/// alone, fails.
fn pop_keeps_the_prune(parent: &RowMap, pop: &RowMap, connected: &RowMap) -> bool {
    pop == &shared_rows(parent, connected)
}

/// The table that holds the store's property cells.
const PROPERTIES: &str = "properties";

/// The pop of the `properties` table across a boundary (module docs): the
/// `undo_log_floor` cell is the connect's, present or absent alike, and
/// every other cell is the parent's.
///
/// A pop that restores the floor fails, and so does a pop that keeps a
/// chain-state cell the connect rewrote.
fn pop_keeps_the_floor(parent: &RowMap, pop: &RowMap, connected: &RowMap) -> bool {
    let floor = UndoLogFloorCell::KEY.as_bytes();
    let others = |cells: &RowMap| {
        cells
            .iter()
            .filter(|(key, _)| key.as_slice() != floor)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<RowMap>()
    };
    pop.get(floor) == connected.get(floor) && others(pop) == others(parent)
}

/// What a pop writes into the own-bundle marks, after the sweep.
///
/// `popped_height` is the block being popped: `forget_filed` drops its
/// mark (`pop.rs`). `returned` are the heights whose own bundle came back
/// to the queue: `note_bundle_returned` advances those residences. The
/// drop is applied first, so a height in both is gone. Both writes survive
/// the reconnect.
struct MarkWrites {
    popped_height: BlockHeight,
    returned: BTreeSet<BlockHeight>,
}

/// The redb key of a bundle table row at `height`.
///
/// The queue and the marks are `TableDefinition<u64, _>` keyed by
/// `BlockHeight::to_raw` (`bundle_queue.rs`). The stored bytes are redb's
/// `u64` encoding, so the oracle does not write an endianness of its own.
fn height_key(height: BlockHeight) -> [u8; 8] {
    let raw = height.to_raw();
    <u64 as redb::Value>::as_bytes(&raw)
}

/// The block a mark or queue key names.
///
/// # Panics
///
/// If `key` is not the eight bytes [`height_key`] writes. A stored key is.
fn height_of(key: &[u8]) -> BlockHeight {
    assert_eq!(key.len(), 8, "a bundle table's key is eight bytes");
    BlockHeight::from_raw(<u64 as redb::Value>::from_bytes(key))
}

/// `before`, then the pop's own mark writes ([`MarkWrites`]).
///
/// A returned height with no row is not invented: `note_bundle_returned`
/// leaves a missing mark as it stands. The popped height is removed before
/// any residence advances.
fn marks_kept(mut before: RowMap, writes: &MarkWrites) -> RowMap {
    before.remove(height_key(writes.popped_height).as_slice());
    for at in &writes.returned {
        let key = height_key(*at);
        let Some(row) = before.get(key.as_slice()).cloned() else {
            continue;
        };
        let mark = FiledMark::decode(&row).expect("a mark decodes");
        let advanced = FiledMark {
            hash: mark.hash,
            residence: mark
                .residence
                .next()
                .expect("a bundle cannot return to the queue 2^64 times"),
        };
        before.insert(key.to_vec(), advanced.encode());
    }
    before
}

/// The pop of the own-bundle marks.
///
/// The baseline is the prune when `swept` is the connect that swept, and
/// the marks as they stood when it is not (a reconnect). [`marks_kept`]
/// then applies the pop's writes. With nothing returned and no row at the
/// popped height, that baseline is the answer: the same map as
/// [`pop_keeps_the_prune`] on a pop, and the parent on a reconnect.
///
/// A returned mark left at its old residence fails, and so does a mark the
/// pop did not return that moved, a swept mark the pop restored, and the
/// popped height's mark kept.
fn pop_keeps_the_marks(
    parent: &RowMap,
    got: &RowMap,
    swept: Option<&RowMap>,
    writes: &MarkWrites,
) -> bool {
    let before = match swept {
        Some(connected) => shared_rows(parent, connected),
        None => parent.clone(),
    };
    got == &marks_kept(before, writes)
}

/// Heights whose queue row the pop put back, and whose connected mark
/// names that row's bundle.
///
/// A row in both queues was not returned. A different hash, or no mark,
/// is a bundle that is not this node's. The popped block's own entry is
/// unqueued before the section returns, so it is absent here;
/// [`MarkWrites::popped_height`] drops that mark.
fn returned_heights(
    connected_queue: &RowMap,
    connected_marks: &RowMap,
    popped_queue: &RowMap,
) -> BTreeSet<BlockHeight> {
    popped_queue
        .iter()
        .filter(|(key, _)| !connected_queue.contains_key(key.as_slice()))
        .filter_map(|(key, entry)| {
            let queued = QueuedBundle::decode(entry).expect("a queue row decodes");
            let stored = connected_marks.get(key.as_slice())?;
            let mark = FiledMark::decode(stored).expect("a mark decodes");
            (mark.hash.as_bytes() == queued.reference.prunable_hash()).then(|| height_of(key))
        })
        .collect()
}

/// What an emission claim is priced from. The terms stay with the caller:
/// one chain prices every epoch from one share, another recomputes the
/// share per epoch.
pub struct EmissionClaimParts<'a> {
    pub spender: &'a Spender,
    pub owner: &'a Owner<'a>,
    pub keys: &'a ArchivalPKeys,
    /// The persona's two coins (`MARKET_STAKE_ENTRY.md` SL-D13): the one
    /// proved as the backing, and the other. The claim spends both.
    pub backing_key: [u8; 32],
    pub other_key: [u8; 32],
    pub terms: ClaimTerms,
    pub connecting: BlockHeight,
    pub tx_key: [u8; 32],
    /// The claim's randomness: `None` is the OS's; `Some` the forge's
    /// seeds (`forge` only).
    pub seeds: Option<&'a EmissionSeeds>,
}

/// Assemble `parts` at the fee the daemon asks of it ([`crate::priced`]):
/// the rung a wallet pays by default for the block it is listed in, over a sizing
/// assembly from the OS's randomness and a fresh transaction key, then
/// assembled once from `parts`' own seeds and key and held to that price.
///
/// # Panics
///
/// If the OS's randomness is unavailable for the sizing key, if the
/// assembled claim does not parse, or if it weighs other than its sizing
/// assembly at its fee ([`crate::priced::assert_priced`]).
pub async fn priced_emission_claim(
    scenario: &mut Scenario<FreeHash>,
    parts: EmissionClaimParts<'_>,
) -> Transaction {
    let rate = scenario.connecting_default_rate().await;
    let network = scenario.network();
    let assemble = |seeds: Option<&EmissionSeeds>, tx_key: &TxKey, fee: u64| {
        let backing = parts
            .spender
            .owned_input(parts.owner, parts.backing_key, parts.connecting);
        let other = parts
            .spender
            .owned_input(parts.owner, parts.other_key, parts.connecting);
        let claim = assemble_emission_claim_drawing(
            seeds,
            parts.keys,
            tx_key,
            backing.input,
            other.input,
            parts.terms.clone(),
            fee,
            &network,
            &backing.tree,
        );
        Transaction::from_bytes(&claim.bytes).expect("the claim parses")
    };
    let sizing_key = TxKey::random().expect("the OS's randomness");
    let sized = assemble(None, &sizing_key, SIZING_FEE);
    let fee = fee_at(&sized, rate);
    let claim = assemble(parts.seeds, &TxKey::seeded(parts.tx_key), fee);
    assert_priced(&claim, &sized, rate);
    claim
}

/// A spender over `network`'s chain `chain` that owns `keys` before the
/// block at `join_height` is scanned, then every later block. The outputs
/// those keys name are paid in that block; scanning it first and owning
/// them after misses them.
pub fn spender_owning_before(
    network: shekyl_network::NetworkId,
    chain: &[Mined],
    join_height: BlockHeight,
    keys: &[[u8; 32]],
) -> Spender {
    let split = usize::try_from(join_height.to_raw()).expect("a join height fits");
    let mut spender = Spender::on(network, &chain[..split]);
    for key in keys {
        spender.own(*key);
    }
    for block in &chain[split..] {
        spender.push(block);
    }
    spender
}

/// The block of `chain` at `height`. A chain mined from genesis is indexed
/// by height; one resumed from a snapshot starts at its first block mined
/// since.
///
/// # Panics
///
/// If `chain` holds no block at `height`.
#[must_use]
pub fn block_at(chain: &[Mined], height: BlockHeight) -> &Mined {
    let first = chain.first().expect("a chain with a block").height.to_raw();
    let at = height
        .to_raw()
        .checked_sub(first)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| chain.get(offset))
        .unwrap_or_else(|| panic!("the chain holds no block at {height}"));
    assert_eq!(at.height, height, "a chain's blocks are consecutive");
    at
}

/// Feed `spender` every block of `chain` it has not seen.
pub fn catch_up(spender: &mut Spender, chain: &[Mined], seen: &mut usize) {
    for block in &chain[*seen..] {
        spender.push(block);
    }
    *seen = chain.len();
}

/// The store at one tip, as the three reads give it.
struct Tip {
    height: BlockHeight,
    archival: ArchivalSnapshot,
    digest: crate::trace::Digest,
    rows: BTreeMap<&'static str, RawRows>,
}

/// Read the store at its tip.
async fn tip_of(scenario: &Scenario<FreeHash>) -> Tip {
    let facts = scenario.facts().await.expect("facts");
    Tip {
        height: BlockHeight::from_raw(facts.connecting.to_raw() - 1),
        archival: scenario
            .connector()
            .ask(ArchivalState)
            .await
            .expect("the archival snapshot"),
        digest: scenario.digest().await.expect("the digest"),
        rows: scenario.table_rows().await.expect("the rows"),
    }
}

fn indexed(rows: &RawRows) -> RowMap {
    rows.iter().cloned().collect()
}

/// `table`'s rows in `tip`, by key; none when the file has no such table.
fn rows_of(tip: &Tip, table: &str) -> RowMap {
    tip.rows.get(table).map(indexed).unwrap_or_default()
}

/// Heights a pop returned to the queue whose mark names that bundle
/// ([`returned_heights`]).
fn returned_marks(connected: &Tip, popped: &Tip) -> BTreeSet<BlockHeight> {
    returned_heights(
        &rows_of(connected, BUNDLE_QUEUE),
        &rows_of(connected, BUNDLE_FILED),
        &rows_of(popped, BUNDLE_QUEUE),
    )
}

/// Which connect a prune reads. On a boundary pop the two are the same
/// tip; on any other pop only the sweep is present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PruneFrom {
    /// Bodies a connect released. Passed to [`assert_same`] as `swept`.
    Swept,
    /// Rows a boundary retired. Passed to [`assert_same`] as `connected`.
    Connected,
}

/// How a pop is allowed to differ from its parent in one table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PopKind {
    /// Byte for byte the parent.
    Exact,
    /// [`pop_keeps_the_prune`], against [`PruneFrom`].
    Prune(PruneFrom),
    /// [`pop_keeps_the_floor`].
    Floor,
    /// [`pop_keeps_the_marks`].
    Marks,
}

/// The rule for `table`.
///
/// `boundary` is a pruning-boundary pop. `sweeping` is any pop: a connect
/// swept bodies at every height. A reconnect is neither. Marks are first,
/// so the filed table stays this rule even if a list also names it.
fn pop_kind(table: &str, boundary: bool, sweeping: bool) -> PopKind {
    if table == BUNDLE_FILED {
        PopKind::Marks
    } else if boundary && table == PROPERTIES {
        PopKind::Floor
    } else if sweeping && SWEPT_AT_A_CONNECT.contains(&table) {
        PopKind::Prune(PruneFrom::Swept)
    } else if boundary && RETIRED_AT_A_BOUNDARY.contains(&table) {
        PopKind::Prune(PruneFrom::Connected)
    } else {
        PopKind::Exact
    }
}

/// `got` is the store `parent` describes.
///
/// [`pop_kind`] chooses the rule. A boundary pop passes the connect as
/// `connected` and, like every pop, as `swept`. A reconnect passes neither:
/// every table but the marks compares exactly, and the marks keep the
/// pop's writes (`writes`).
fn assert_same(
    step: &str,
    parent: &Tip,
    got: &Tip,
    connected: Option<&Tip>,
    swept: Option<&Tip>,
    writes: &MarkWrites,
) {
    assert_eq!(got.height, parent.height, "{step}: the tip");
    let families: Vec<_> = SnapshotFamily::ALL
        .into_iter()
        .filter(|family| {
            let want = parent.archival.rows(*family);
            let have = got.archival.rows(*family);
            let kept = match connected {
                Some(connected) if FAMILIES_RETIRED_AT_A_BOUNDARY.contains(family) => {
                    pop_keeps_the_prune(want, have, connected.archival.rows(*family))
                }
                _ => want == have,
            };
            !kept
        })
        .map(SnapshotFamily::name)
        .collect();
    assert!(
        families.is_empty(),
        "{step}: archival families differ: {families:?}"
    );
    let none = RawRows::new();
    let names: BTreeSet<&str> = parent.rows.keys().chain(got.rows.keys()).copied().collect();
    let differ: Vec<&str> = names
        .into_iter()
        .filter(|table| {
            let want = parent.rows.get(table).unwrap_or(&none);
            let have = got.rows.get(table).unwrap_or(&none);
            let rows_at = |tip: &Tip| indexed(tip.rows.get(table).unwrap_or(&none));
            match pop_kind(table, connected.is_some(), swept.is_some()) {
                PopKind::Exact => want != have,
                PopKind::Prune(from) => {
                    let source = match from {
                        PruneFrom::Swept => swept,
                        PruneFrom::Connected => connected,
                    };
                    let source = source.expect("a prune names the connect it came from");
                    !pop_keeps_the_prune(&indexed(want), &indexed(have), &rows_at(source))
                }
                PopKind::Floor => {
                    let connected = connected.expect("a floor is a boundary's");
                    !pop_keeps_the_floor(&indexed(want), &indexed(have), &rows_at(connected))
                }
                PopKind::Marks => {
                    let swept_marks = swept.map(|tip| rows_of(tip, BUNDLE_FILED));
                    !pop_keeps_the_marks(
                        &indexed(want),
                        &indexed(have),
                        swept_marks.as_ref(),
                        writes,
                    )
                }
            }
        })
        .collect();
    // On a boundary pop the parent-to-pop difference alone can show only
    // the rows that were right to differ; the connect-to-pop difference
    // names a row the pop restored or kept against its rule.
    let detail: Vec<String> = differ
        .iter()
        .map(|table| {
            let got_rows = got.rows.get(table).unwrap_or(&none);
            let from_parent = table_diff(
                &format!("{table}, parent -> pop"),
                parent.rows.get(table).unwrap_or(&none),
                got_rows,
            );
            match connected {
                Some(connected) => format!(
                    "{from_parent}\n{}",
                    table_diff(
                        &format!("{table}, connect -> pop"),
                        connected.rows.get(table).unwrap_or(&none),
                        got_rows,
                    )
                ),
                None => from_parent,
            }
        })
        .collect();
    assert!(
        differ.is_empty(),
        "{step}: tables differ: {differ:?}\n{}",
        detail.join("\n")
    );
    assert_eq!(got.digest, parent.digest, "{step}: the digest");
}

/// One table's difference, for the failure message: the row counts, then
/// up to four keys present on one side only or with unequal values.
fn table_diff(table: &str, want: &RawRows, got: &RawRows) -> String {
    let want: BTreeMap<&[u8], &[u8]> = want
        .iter()
        .map(|(key, value)| (key.as_slice(), value.as_slice()))
        .collect();
    let got: BTreeMap<&[u8], &[u8]> = got
        .iter()
        .map(|(key, value)| (key.as_slice(), value.as_slice()))
        .collect();
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let only_want: Vec<String> = want
        .keys()
        .filter(|key| !got.contains_key(*key))
        .take(4)
        .map(|key| hex(key))
        .collect();
    let only_got: Vec<String> = got
        .keys()
        .filter(|key| !want.contains_key(*key))
        .take(4)
        .map(|key| hex(key))
        .collect();
    let unequal: Vec<String> = want
        .iter()
        .filter_map(|(key, value)| {
            got.get(key)
                .filter(|held| *held != value)
                .map(|held| format!("{}: {} -> {}", hex(key), hex(value), hex(held)))
        })
        .take(4)
        .collect();
    format!(
        "  {table}: {} rows wanted, {} held; only wanted {only_want:?}; only held {only_got:?}; unequal {unequal:?}",
        want.len(),
        got.len()
    )
}

/// Blocks round-tripped since [`Driven::round_trip_from_here`], and the
/// store the next pop is compared against.
struct TripLedger {
    parent: Tip,
    trips: u64,
    boundaries: u64,
    /// Round-tripped blocks that closed an epoch: at a zero budget, and
    /// with one.
    closes: [u64; 2],
}

enum Recording {
    Straight,
    /// Boxed: the ledger holds three store snapshots, and a straight chain
    /// does not carry them.
    RoundTrip(Box<TripLedger>),
}

/// A scenario and the blocks connected on it. See the module docs.
pub struct Driven {
    pub scenario: Scenario<FreeHash>,
    pub chain: Vec<Mined>,
    recording: Recording,
}

impl Driven {
    /// A straight chain. Round-tripping starts at [`Self::round_trip_from_here`].
    pub fn begin(scenario: Scenario<FreeHash>, chain: Vec<Mined>) -> Self {
        Self {
            scenario,
            chain,
            recording: Recording::Straight,
        }
    }

    /// The height of the next block, one past the last held. A chain resumed
    /// from a snapshot holds only the blocks mined since.
    pub fn height(&self) -> BlockHeight {
        self.chain
            .last()
            .map_or(BlockHeight::ZERO, |tip| tip.height + BlockCount::ONE)
    }

    /// The scenario and the chain back, for a caller that mines on past
    /// what it handed to the drive. A round trip's ledger goes with the
    /// drive.
    pub fn into_parts(self) -> (Scenario<FreeHash>, Vec<Mined>) {
        (self.scenario, self.chain)
    }

    /// From the next block on, [`Self::connect`] pops and reconnects.
    pub async fn round_trip_from_here(&mut self) {
        assert!(
            matches!(self.recording, Recording::Straight),
            "round-tripping starts once"
        );
        let parent = tip_of(&self.scenario).await;
        self.recording = Recording::RoundTrip(Box::new(TripLedger {
            parent,
            trips: 0,
            boundaries: 0,
            closes: [0, 0],
        }));
    }

    /// Blocks round-tripped. Zero on a straight chain.
    pub fn trips(&self) -> u64 {
        match &self.recording {
            Recording::RoundTrip(ledger) => ledger.trips,
            Recording::Straight => 0,
        }
    }

    /// Of [`Self::trips`], how many were pruning boundaries.
    pub fn boundaries(&self) -> u64 {
        match &self.recording {
            Recording::RoundTrip(ledger) => ledger.boundaries,
            Recording::Straight => 0,
        }
    }

    /// Round-tripped epoch closes: index 0 at a zero budget, index 1 with one.
    pub fn closes(&self) -> [u64; 2] {
        match &self.recording {
            Recording::RoundTrip(ledger) => ledger.closes,
            Recording::Straight => [0, 0],
        }
    }

    /// Connect the next block listing `listed`. A refusal is returned and
    /// not popped: the block never landed. A connected block is popped and
    /// connected again when round-tripping.
    pub async fn connect(&mut self, listed: Vec<Transaction>) -> Result<Mined, StepOutcome> {
        self.connect_admitting(listed).await.map(|(block, _)| block)
    }

    /// [`Self::connect`], reporting the bundles the block admitted. Every
    /// block carries the queued bundles inside its window as its section,
    /// as the node's template does; an empty queue is an empty section. A
    /// round trip pops the block, which returns its bundles to the queue
    /// (the switch's C3), and reconnects it carrying them again, so the
    /// block it reconnects is the same block.
    pub async fn connect_admitting(
        &mut self,
        listed: Vec<Transaction>,
    ) -> Result<(Mined, Vec<shekyl_chain_rules::Admitted>), StepOutcome> {
        let next = self.scenario.next_template(listed).await?;
        let (block, admitted) = self.scenario.connect_next_admitting(next).await?;
        if !matches!(self.recording, Recording::RoundTrip(_)) {
            self.chain.push(block.clone());
            return Ok((block, admitted));
        }
        let schedule = self.scenario.settlement_schedule();
        let parent_height = match &self.recording {
            Recording::RoundTrip(ledger) => ledger.parent.height,
            Recording::Straight => unreachable!("round-tripping was just matched"),
        };
        assert_eq!(block.height, parent_height + BlockCount::ONE);
        let connected = tip_of(&self.scenario).await;
        let rewound = self
            .scenario
            .rewind_to(parent_height)
            .await
            .expect("the rewind answers");
        assert!(
            matches!(rewound, Rewound::Popped { popped: 1, .. }),
            "block {} pops: {rewound:?}",
            block.height
        );
        let popped = tip_of(&self.scenario).await;
        let writes = MarkWrites {
            popped_height: block.height,
            returned: returned_marks(&connected, &popped),
        };
        {
            let parent = match &self.recording {
                Recording::RoundTrip(ledger) => &ledger.parent,
                Recording::Straight => unreachable!("round-tripping was just matched"),
            };
            assert_same(
                &format!("popping block {}", block.height),
                parent,
                &popped,
                is_pruning_boundary(block.height, schedule).then_some(&connected),
                Some(&connected),
                &writes,
            );
        }
        let (again, readmitted) = self
            .scenario
            .connect_next_admitting(NextBlock {
                height: block.height,
                template: block.template.clone(),
                seed: block.seed,
                target: block.target,
            })
            .await
            .unwrap_or_else(|outcome| panic!("block {} reconnects: {outcome}", block.height));
        assert_eq!(
            readmitted.len(),
            admitted.len(),
            "block {} re-admits the bundles its pop returned to the queue",
            block.height
        );
        assert_eq!(again.hash, block.hash, "the same block");
        assert_eq!(again.archival, block.archival, "the same delta");
        let reconnected = tip_of(&self.scenario).await;
        // The reconnect keeps the pop's mark writes: a residence the pop
        // advanced stays advanced, and the mark at the popped height
        // stays gone.
        assert_same(
            &format!("reconnecting block {}", block.height),
            &connected,
            &reconnected,
            None,
            None,
            &writes,
        );
        let close_slot = again
            .archival
            .close()
            .map(|close| usize::from(close.budget().to_raw() != 0));
        if let Recording::RoundTrip(ledger) = &mut self.recording {
            if let Some(slot) = close_slot {
                ledger.closes[slot] += 1;
            }
            ledger.trips += 1;
            ledger.boundaries += u64::from(is_pruning_boundary(again.height, schedule));
            ledger.parent = reconnected;
        }
        self.chain.push(again.clone());
        Ok((again, readmitted))
    }

    /// [`Self::connect_admitting`] for a listing the daemon's pool judged
    /// first, as [`Scenario::mine_admitted`] judges one: the pool admits
    /// every body or the block is never formed, and the block lists the
    /// bodies the pool admitted, in that order (`CHAIN_FORGE.md` §11.4).
    /// The block records [`PoolPassage::Admitted`].
    ///
    /// # Errors
    ///
    /// [`ListingFault::Pool`] for the first body the pool refuses, or
    /// [`ListingFault::Step`] for a block that did not land.
    ///
    /// # Panics
    ///
    /// If the block lists other bodies than the pool admitted.
    pub async fn connect_admitting_pooled(
        &mut self,
        listed: Vec<Transaction>,
    ) -> Result<(Mined, Vec<shekyl_chain_rules::Admitted>), ListingFault> {
        self.scenario
            .admit(&listed)
            .await
            .map_err(ListingFault::Pool)?;
        let offered: Vec<_> = listed.iter().map(|tx| tx.txid_parts().hash).collect();
        let (mut block, admitted) = self
            .connect_admitting(listed)
            .await
            .map_err(ListingFault::Step)?;
        let connected: Vec<_> = block
            .template
            .transactions
            .iter()
            .map(|tx| tx.txid_parts().hash)
            .collect();
        assert_eq!(
            connected, offered,
            "the block lists the transactions the pool admitted"
        );
        block.pool_passage = PoolPassage::Admitted;
        self.chain
            .last_mut()
            .expect("the block just connected")
            .pool_passage = PoolPassage::Admitted;
        Ok((block, admitted))
    }

    /// Empty blocks until `to` is the next height. Each goes through
    /// [`Self::connect`].
    pub async fn advance_to(&mut self, to: BlockHeight) {
        while self.height() < to {
            self.connect(Vec::new()).await.expect("empty blocks land");
        }
    }

    /// Reread the trip's parent after a write beside a block (a filed
    /// bundle). A straight chain has no parent to reread.
    pub async fn wrote_beside_a_block(&mut self) {
        if matches!(self.recording, Recording::RoundTrip(_)) {
            let parent = tip_of(&self.scenario).await;
            if let Recording::RoundTrip(ledger) = &mut self.recording {
                ledger.parent = parent;
            }
        }
    }

    /// Stop the connector and remove the store.
    pub async fn close(self) {
        self.scenario.close().await;
    }
}

/// A restored prune is not the pop the boundary left. Red edit: accept a
/// pop that equals its parent without reading the connected row.
#[test]
fn a_restored_prune_is_not_the_parent_the_connect_left() {
    let key = vec![1];
    let parent_value = vec![9];
    let rewritten = vec![4];
    let parent = BTreeMap::from([(key.clone(), parent_value)]);
    let untouched = parent.clone();
    assert!(pop_keeps_the_prune(&parent, &parent, &untouched));

    let deleted = BTreeMap::new();
    assert!(pop_keeps_the_prune(&parent, &deleted, &deleted));
    assert!(
        !pop_keeps_the_prune(&parent, &parent, &deleted),
        "restoring a deleted key fails"
    );

    let connected = BTreeMap::from([(key.clone(), rewritten.clone())]);
    let kept = connected.clone();
    assert!(pop_keeps_the_prune(&parent, &kept, &connected));
    assert!(
        !pop_keeps_the_prune(&parent, &parent, &connected),
        "restoring a rewritten key fails"
    );

    let added = vec![2];
    let only_connected = BTreeMap::from([(added, vec![1])]);
    let empty = BTreeMap::new();
    assert!(pop_keeps_the_prune(&empty, &empty, &only_connected));
    assert!(
        !pop_keeps_the_prune(&empty, &only_connected, &only_connected),
        "a row the block added stays gone"
    );
    assert!(
        !pop_keeps_the_prune(&parent, &deleted, &untouched),
        "a pop does not delete a row the connect left"
    );
}

/// A boundary pop keeps the raised undo floor and restores every other
/// property cell. Red edits: compare the whole table with
/// [`pop_keeps_the_prune`] (the nightly's false red from 2026-11-02, a
/// restored `total_burned` read as a restored prune), or with the parent.
#[test]
fn a_boundary_pop_keeps_the_floor_and_restores_the_chain_state_cells() {
    let floor = UndoLogFloorCell::KEY.as_bytes().to_vec();
    let burned = shekyl_chain_store::codec::TotalBurnedCell::KEY
        .as_bytes()
        .to_vec();
    let cells = |floor_at: Option<u8>, burned_at: u8| {
        let mut cells = BTreeMap::from([(burned.clone(), vec![burned_at])]);
        if let Some(at) = floor_at {
            cells.insert(floor.clone(), vec![at]);
        }
        cells
    };
    let parent = cells(Some(37), 5);
    let connected = cells(Some(39), 6);

    assert!(pop_keeps_the_floor(
        &parent,
        &cells(Some(39), 5),
        &connected
    ));
    assert!(
        !pop_keeps_the_prune(&parent, &cells(Some(39), 5), &connected),
        "the per-table rule refuses the right pop"
    );
    assert!(
        !pop_keeps_the_floor(&parent, &cells(Some(37), 5), &connected),
        "restoring the floor fails"
    );
    assert!(
        !pop_keeps_the_floor(&parent, &cells(Some(39), 6), &connected),
        "keeping the connect's burn fails"
    );

    // The first boundary creates the cell, and the pop leaves it.
    let first = cells(None, 5);
    let created = cells(Some(3), 5);
    assert!(pop_keeps_the_floor(&first, &created, &created));
    assert!(
        !pop_keeps_the_floor(&first, &first, &created),
        "dropping the created floor fails"
    );
}

/// A pop drops the mark at its own height and advances a returned
/// residence. Red edits: leave the returned mark, advance a mark the pop
/// did not return, keep the popped height's mark, restore a swept mark.
#[test]
fn a_pop_drops_its_own_mark_and_advances_a_returned_residence() {
    use shekyl_chain_store::codec::BundleResidence;
    use shekyl_types::PrunableHash;

    let returned_at = BlockHeight::from_raw(10);
    let held = BlockHeight::from_raw(11);
    let swept_away = BlockHeight::from_raw(12);
    let connect_only = BlockHeight::from_raw(13);
    let popped = BlockHeight::from_raw(20);
    let missing = BlockHeight::from_raw(30);
    const RETURNED: [u8; 32] = [0x11; 32];
    const HELD: [u8; 32] = [0x22; 32];
    const SWEPT: [u8; 32] = [0x33; 32];
    const ADDED: [u8; 32] = [0x44; 32];
    const OWN: [u8; 32] = [0x55; 32];
    let first = BundleResidence::FIRST;
    let next = first.next().expect("the first residence has a next");
    let mark = |hash: [u8; 32], residence: BundleResidence| {
        FiledMark {
            hash: PrunableHash::from_bytes(hash),
            residence,
        }
        .encode()
    };
    let row = |at: BlockHeight, hash: [u8; 32], residence: BundleResidence| {
        (height_key(at).to_vec(), mark(hash, residence))
    };
    let parent = RowMap::from([
        row(returned_at, RETURNED, first),
        row(held, HELD, first),
        row(swept_away, SWEPT, first),
        row(popped, OWN, first),
    ]);
    let connected = RowMap::from([
        row(returned_at, RETURNED, first),
        row(held, HELD, first),
        row(connect_only, ADDED, first),
        row(popped, OWN, first),
    ]);
    let writes = MarkWrites {
        popped_height: popped,
        returned: BTreeSet::from([returned_at]),
    };
    let advanced = RowMap::from([row(returned_at, RETURNED, next), row(held, HELD, first)]);
    assert!(pop_keeps_the_marks(
        &parent,
        &advanced,
        Some(&connected),
        &writes
    ));

    let mut stale = advanced.clone();
    stale.insert(height_key(returned_at).to_vec(), mark(RETURNED, first));
    assert!(
        !pop_keeps_the_marks(&parent, &stale, Some(&connected), &writes),
        "a returned mark left at its old residence fails"
    );
    let mut moved = advanced.clone();
    moved.insert(height_key(held).to_vec(), mark(HELD, next));
    assert!(
        !pop_keeps_the_marks(&parent, &moved, Some(&connected), &writes),
        "a mark the pop did not return stays"
    );
    let mut kept_own = advanced.clone();
    kept_own.insert(height_key(popped).to_vec(), mark(OWN, first));
    assert!(
        !pop_keeps_the_marks(&parent, &kept_own, Some(&connected), &writes),
        "the popped height's mark is gone"
    );
    let mut restored = advanced.clone();
    restored.insert(height_key(swept_away).to_vec(), mark(SWEPT, first));
    assert!(
        !pop_keeps_the_marks(&parent, &restored, Some(&connected), &writes),
        "a swept mark stays swept"
    );

    let stayed = RowMap::from([
        row(returned_at, RETURNED, next),
        row(held, HELD, first),
        row(connect_only, ADDED, first),
    ]);
    assert!(pop_keeps_the_marks(&connected, &stayed, None, &writes));
    let mut rewound = stayed.clone();
    rewound.insert(height_key(returned_at).to_vec(), mark(RETURNED, first));
    assert!(
        !pop_keeps_the_marks(&connected, &rewound, None, &writes),
        "a reconnect does not rewind a residence"
    );
    let mut reappeared = stayed.clone();
    reappeared.insert(height_key(popped).to_vec(), mark(OWN, first));
    assert!(
        !pop_keeps_the_marks(&connected, &reappeared, None, &writes),
        "a reconnect does not restore the dropped mark"
    );

    let quiet = MarkWrites {
        popped_height: missing,
        returned: BTreeSet::new(),
    };
    let shared = shared_rows(&parent, &connected);
    assert!(pop_keeps_the_marks(
        &parent,
        &shared,
        Some(&connected),
        &quiet
    ));
    assert!(pop_keeps_the_prune(&parent, &shared, &connected));
    let dropping = MarkWrites {
        popped_height: popped,
        returned: BTreeSet::new(),
    };
    assert!(
        !pop_keeps_the_marks(&parent, &shared, Some(&connected), &dropping),
        "a row at the popped height is not the prune"
    );

    let nowhere = MarkWrites {
        popped_height: missing,
        returned: BTreeSet::from([missing]),
    };
    assert!(pop_keeps_the_marks(
        &parent,
        &shared,
        Some(&connected),
        &nowhere
    ));
    let mut invented = shared.clone();
    invented.insert(height_key(missing).to_vec(), mark(RETURNED, next));
    assert!(
        !pop_keeps_the_marks(&parent, &invented, Some(&connected), &nowhere),
        "a returned height with no mark grows no row"
    );

    let both = MarkWrites {
        popped_height: popped,
        returned: BTreeSet::from([popped, returned_at]),
    };
    let mut dropped = shared.clone();
    dropped.remove(height_key(popped).as_slice());
    dropped.insert(height_key(returned_at).to_vec(), mark(RETURNED, next));
    assert!(pop_keeps_the_marks(
        &parent,
        &dropped,
        Some(&connected),
        &both
    ));
    let mut bumped = dropped.clone();
    bumped.insert(height_key(popped).to_vec(), mark(OWN, next));
    assert!(
        !pop_keeps_the_marks(&parent, &bumped, Some(&connected), &both),
        "a height the pop both drops and returns is dropped"
    );
}

/// The mark table is its own rule, and a height key is the store's key.
#[test]
fn a_mark_is_not_a_swept_body_and_its_key_is_the_stores() {
    use shekyl_archival_retention::{BundleKept, BundleRef, PassBitmap, BUNDLE_SEED_LEN};
    use shekyl_chain_store::codec::BundleResidence;
    use shekyl_types::{BlockHash, PrunableHash};

    assert!(!SWEPT_AT_A_CONNECT.contains(&BUNDLE_FILED));
    assert!(!RETIRED_AT_A_BOUNDARY.contains(&PROPERTIES));
    assert!(SWEPT_AT_A_CONNECT
        .iter()
        .all(|table| !RETIRED_AT_A_BOUNDARY.contains(table)));
    assert_eq!(
        pop_kind(BUNDLE_FILED, false, false),
        PopKind::Marks,
        "a reconnect still writes marks"
    );
    assert_eq!(pop_kind(BUNDLE_FILED, true, true), PopKind::Marks);
    assert_eq!(
        pop_kind(BUNDLE_BODY, false, true),
        PopKind::Prune(PruneFrom::Swept)
    );
    assert_eq!(pop_kind(BUNDLE_BODY, false, false), PopKind::Exact);
    assert_eq!(pop_kind(BUNDLE_BODY, true, false), PopKind::Exact);
    assert_eq!(
        pop_kind(PROPERTIES, true, true),
        PopKind::Floor,
        "the floor is a boundary's, ahead of any sweep"
    );
    assert_eq!(pop_kind(PROPERTIES, false, true), PopKind::Exact);
    let retired = RETIRED_AT_A_BOUNDARY[0];
    assert_eq!(
        pop_kind(retired, true, false),
        PopKind::Prune(PruneFrom::Connected)
    );
    assert_eq!(pop_kind(retired, false, true), PopKind::Exact);

    let at = BlockHeight::from_raw(0x0102);
    let key = height_key(at);
    let raw = at.to_raw();
    assert_eq!(key, <u64 as redb::Value>::as_bytes(&raw));
    assert_eq!(key, raw.to_le_bytes());
    assert_eq!(height_of(&key), at);

    let own = [0x11; 32];
    let other = [0x66; 32];
    let returned_at = BlockHeight::from_raw(10);
    let held = BlockHeight::from_raw(11);
    let queued = |at: BlockHeight, hash: [u8; 32]| {
        let reference = BundleRef::new(
            BundleKept {
                h: at,
                seed: [0; BUNDLE_SEED_LEN],
                passes: PassBitmap::none(),
                support: PassBitmap::none(),
            },
            hash,
        );
        let row = QueuedBundle {
            reference,
            tip_height: at,
            tip_hash: BlockHash::from_bytes([0; 32]),
        };
        (height_key(at).to_vec(), row.encode())
    };
    let marked = |at: BlockHeight, hash: [u8; 32]| {
        (
            height_key(at).to_vec(),
            FiledMark {
                hash: PrunableHash::from_bytes(hash),
                residence: BundleResidence::FIRST,
            }
            .encode(),
        )
    };
    let connected_queue = RowMap::from([queued(held, own)]);
    let popped_queue = RowMap::from([queued(returned_at, own), queued(held, own)]);
    let marks = RowMap::from([marked(returned_at, own), marked(held, own)]);
    assert_eq!(
        returned_heights(&connected_queue, &marks, &popped_queue),
        BTreeSet::from([returned_at])
    );
    let mismatched = RowMap::from([queued(returned_at, other)]);
    assert!(returned_heights(&RowMap::new(), &marks, &mismatched).is_empty());
    let unmarked = BlockHeight::from_raw(12);
    let no_mark = RowMap::from([queued(unmarked, own)]);
    assert!(returned_heights(&RowMap::new(), &marks, &no_mark).is_empty());
    assert!(
        returned_heights(&popped_queue, &marks, &popped_queue).is_empty(),
        "a row both queues hold was not returned"
    );
}
