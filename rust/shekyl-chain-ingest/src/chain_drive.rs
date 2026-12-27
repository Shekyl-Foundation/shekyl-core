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
//! The pop equals its parent, except on a pruning boundary and only in the
//! tables and archival families the boundary batch retires. There the pop
//! is the keys the parent and the connect share, at the connect's value:
//! a row the connect deleted stays deleted, a row the connect rewrote keeps
//! the rewrite, and a row the connect added is gone. A pop that restores a
//! pruned row fails that predicate even when it equals the parent, which
//! is why a retired family is checked whether or not the snapshot diff
//! reports it. The reconnect is compared exactly, digest included, at
//! every block.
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

/// Tables a connect sweeps for good, at every height: the bodies of the
/// block that has just passed the undo retention (SI-41's main-chain
/// holder, `bundle_holders.rs`), and the own-bundle marks no legal pop
/// can bring back into their window (the connector's upkeep). Neither is
/// chain state, and a legal reorg from any later tip cannot reach what
/// was swept, so a pop does not restore it: [`pop_keeps_the_prune`] at
/// every pop, not only at a boundary's. The marks are held to
/// [`marks_after`] instead, which is that prune and one more step.
const SWEPT_AT_A_CONNECT: &[&str] = &[BUNDLE_BODY, BUNDLE_FILED];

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

/// The pop of a retired table: the keys `parent` and `connected` share,
/// each at `connected`'s value.
///
/// A key only the connect added is absent. A key the connect deleted is
/// absent. A key the connect rewrote keeps the rewrite. Restoring the
/// parent's value, or dropping a key the connect left alone, fails.
fn pop_keeps_the_prune(
    parent: &BTreeMap<Vec<u8>, Vec<u8>>,
    pop: &BTreeMap<Vec<u8>, Vec<u8>>,
    connected: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> bool {
    let shared = parent
        .keys()
        .filter(|key| connected.contains_key(*key))
        .count();
    pop.len() == shared
        && pop
            .iter()
            .all(|(key, value)| parent.contains_key(key) && connected.get(key) == Some(value))
}

/// The table that holds the store's property cells.
const PROPERTIES: &str = "properties";

/// The pop of the `properties` table across a boundary (module docs): the
/// `undo_log_floor` cell is the connect's, present or absent alike, and
/// every other cell is the parent's.
///
/// A pop that restores the floor fails, and so does a pop that keeps a
/// chain-state cell the connect rewrote.
fn pop_keeps_the_floor(
    parent: &BTreeMap<Vec<u8>, Vec<u8>>,
    pop: &BTreeMap<Vec<u8>, Vec<u8>>,
    connected: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> bool {
    let floor = UndoLogFloorCell::KEY.as_bytes();
    let others = |cells: &BTreeMap<Vec<u8>, Vec<u8>>| {
        cells
            .iter()
            .filter(|(key, _)| key.as_slice() != floor)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    pop.get(floor) == connected.get(floor) && others(pop) == others(parent)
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
            &backing.network,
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

fn indexed(rows: &RawRows) -> BTreeMap<Vec<u8>, Vec<u8>> {
    rows.iter().cloned().collect()
}

/// `table`'s rows in `tip`, by key; none when the file has no such table.
fn rows_of(tip: &Tip, table: &str) -> BTreeMap<Vec<u8>, Vec<u8>> {
    tip.rows.get(table).map(indexed).unwrap_or_default()
}

/// The own-bundle marks a pop moved to their next residence
/// (`WriteBatch::note_bundle_returned`): the pop put an entry for `h` back
/// in the queue (the popped store holds it and the connected one does not),
/// and the mark for `h` names that entry's bundle. A mark for another
/// bundle, or for a height the pop returned nothing to, stays as it was.
///
/// The two keys are one height: the queue and the marks are both keyed by
/// `h` as a `u64`.
fn returned_marks(connected: &Tip, popped: &Tip) -> BTreeSet<Vec<u8>> {
    let queued = rows_of(connected, BUNDLE_QUEUE);
    let marks = rows_of(connected, BUNDLE_FILED);
    rows_of(popped, BUNDLE_QUEUE)
        .into_iter()
        .filter(|(h, _)| !queued.contains_key(h))
        .filter(|(h, entry)| {
            let entry = QueuedBundle::decode(entry).expect("a queue row decodes");
            marks.get(h).is_some_and(|mark| {
                let mark = FiledMark::decode(mark).expect("a mark decodes");
                mark.hash.as_bytes() == entry.reference.prunable_hash()
            })
        })
        .map(|(h, _)| h)
        .collect()
}

/// The marks a store holds after a step: `before`, with each mark in
/// `returned` at its next residence. A pop's `before` is the prune of
/// [`pop_keeps_the_prune`], the keys the parent and the connect share at
/// the connect's values; a reconnect's is the connected store's marks.
///
/// The residence is how the relay tells a bundle a pop returned from the
/// residence it already sent (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §7.5,
/// "Resend"), so a pop does not restore it: a pop that left a returned
/// mark at its old residence fails here, and so does one that moved a
/// mark the pop did not return.
fn marks_after(
    before: BTreeMap<Vec<u8>, Vec<u8>>,
    returned: &BTreeSet<Vec<u8>>,
) -> BTreeMap<Vec<u8>, Vec<u8>> {
    before
        .into_iter()
        .map(|(h, mark)| {
            if !returned.contains(&h) {
                return (h, mark);
            }
            let mark = FiledMark::decode(&mark).expect("a mark decodes");
            let next = FiledMark {
                hash: mark.hash,
                residence: mark
                    .residence
                    .next()
                    .expect("a drive returns a bundle far fewer than 2^64 times"),
            };
            (h, next.encode())
        })
        .collect()
}

/// `got` is the store `parent` describes. With `connected`, `got` is the
/// store after a pop of the block that wrote `connected`, which ran a
/// boundary: retired tables and families satisfy [`pop_keeps_the_prune`],
/// and everything else is equal. With `swept`, `got` is the store after a
/// pop of the block that wrote `swept`: the tables a connect sweeps satisfy
/// [`pop_keeps_the_prune`] against it. Without either, every read is equal
/// — a reconnect. Either way the own-bundle marks are [`marks_after`] with
/// `returned`, the marks the pop moved (empty when no pop returned one).
fn assert_same(
    step: &str,
    parent: &Tip,
    got: &Tip,
    connected: Option<&Tip>,
    swept: Option<&Tip>,
    returned: &BTreeSet<Vec<u8>>,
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
            if *table == BUNDLE_FILED {
                let before = match swept {
                    Some(swept) => {
                        let swept = rows_of(swept, BUNDLE_FILED);
                        indexed(want)
                            .into_keys()
                            .filter_map(|h| swept.get(&h).map(|mark| (h, mark.clone())))
                            .collect()
                    }
                    None => indexed(want),
                };
                return indexed(have) != marks_after(before, returned);
            }
            if let Some(swept) = swept.filter(|_| SWEPT_AT_A_CONNECT.contains(table)) {
                return !pop_keeps_the_prune(
                    &indexed(want),
                    &indexed(have),
                    &indexed(swept.rows.get(table).unwrap_or(&none)),
                );
            }
            let kept = match connected {
                Some(connected) if RETIRED_AT_A_BOUNDARY.contains(table) => pop_keeps_the_prune(
                    &indexed(want),
                    &indexed(have),
                    &indexed(connected.rows.get(table).unwrap_or(&none)),
                ),
                Some(connected) if *table == PROPERTIES => pop_keeps_the_floor(
                    &indexed(want),
                    &indexed(have),
                    &indexed(connected.rows.get(table).unwrap_or(&none)),
                ),
                _ => want == have,
            };
            !kept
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
        let returned = returned_marks(&connected, &popped);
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
                &returned,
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
        // The reconnect is the connected store but for the marks the pop
        // moved: a residence a pop moved does not move back.
        assert_same(
            &format!("reconnecting block {}", block.height),
            &connected,
            &reconnected,
            None,
            None,
            &returned,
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
