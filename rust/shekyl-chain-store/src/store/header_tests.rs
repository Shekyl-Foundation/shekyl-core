// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Header and provenance tests (DRS-E1 increment 2): the schema-version
//! seal and its refusals, the persisted provenance record, and the typed
//! `properties` cell surface.
//!
//! Corruption cases write through a **raw** `redb::Database` on the same
//! path — the "modified by something other than this crate" scenario the
//! `CellCorrupt` docs describe — because the store's own surface has no
//! way to damage its header, which is the point.

use shekyl_types::BlockCount;
use shekyl_units::AtomicUnits;

use super::store_tests::{probe_row, production_horizons, tmp, TestErr, EPOCH, OTHER_EPOCH, PROBE};
use super::*;
use crate::apply_policy::{ApplyPolicy, ArchivalFamily};
use crate::codec::{
    ApplyPolicyCell, Canonical, FollowingDegraded, FollowingDegradedCell, ProbeCell, PropertyCell,
    PropertyCellBytes, Raw, SchemaVersion, SchemaVersionCell, TotalBurnedCell, SCHEMA_VERSION,
};
use crate::family_set::FamilySet;
use crate::redb_recovery::{
    bytes_and_mtime, mark_recovery_required, read_only_open_is_repair_aborted,
};
use crate::schema::PROPERTIES;

const SLASH: &[ArchivalFamily] = &[ArchivalFamily::SlashLog];
const BOND: &[ArchivalFamily] = &[ArchivalFamily::Bond];

fn stubbed(families: &[ArchivalFamily]) -> ApplyPolicy {
    ApplyPolicy::stubbed(families).expect("non-empty")
}

/// Create a store, commit one probe row, drop the handle.
fn seeded(path: impl AsRef<std::path::Path>, policy: ApplyPolicy) {
    let path: &std::path::Path = path.as_ref();
    let store = ChainStore::with_apply_policy(path, policy, EPOCH).expect("create");
    store
        .write(|batch| probe_row(batch, "k", 1))
        .expect("commit");
}

/// Commit an empty batch on `store`; the provenance after it.
fn commit_empty(store: &ChainStore) -> Provenance {
    store.write(|_| Ok::<(), StoreError>(())).expect("commit");
    store.provenance()
}

/// Write raw bytes to a `properties` cell, bypassing the store entirely.
fn raw_put(path: impl AsRef<std::path::Path>, key: &str, value: Option<&[u8]>) {
    let path: &std::path::Path = path.as_ref();
    let db = redb::Database::open(path).expect("raw open");
    let txn = db.begin_write().expect("raw write");
    {
        let mut t = txn.open_table(PROPERTIES).expect("raw properties");
        match value {
            Some(v) => drop(
                t.insert(key, Raw::<PropertyCellBytes>::new(v))
                    .expect("raw insert"),
            ),
            None => drop(t.remove(key).expect("raw remove")),
        }
    }
    txn.commit().expect("raw commit");
}

/// Read raw bytes from a `properties` cell, bypassing the store. `None` if
/// the cell — or the whole table — is absent. redb admits one handle per
/// file per process, so callers drop their `ChainStore` first.
fn raw_get(path: impl AsRef<std::path::Path>, key: &str) -> Option<Vec<u8>> {
    let path: &std::path::Path = path.as_ref();
    let db = redb::Database::open(path).expect("raw open");
    let txn = db.begin_read().expect("raw read");
    let t = match txn.open_table(PROPERTIES) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return None,
        Err(e) => panic!("raw properties: {e}"),
    };
    t.get(key)
        .expect("raw get")
        .map(|g| g.value().bytes().to_vec())
}

// ---------------------------------------------------------------- seal

#[test]
fn a_fresh_store_is_sealed_in_its_first_transaction() {
    let path = tmp("seal");
    drop(ChainStore::create(&path, EPOCH).expect("create"));
    // Sealed at create — before any batch — with the pinned key bytes and
    // the canonical encodings, readable by anything that speaks redb.
    assert_eq!(
        raw_get(&path, "schema_version").as_deref(),
        Some(SCHEMA_VERSION.encode().as_slice())
    );
    assert_eq!(
        raw_get(&path, "apply_policy").as_deref(),
        Some(FamilySet::EMPTY.encode().as_slice())
    );
    // The schedule pin, under the C++ store's key, as LE u64 (SCW-2).
    assert_eq!(
        raw_get(&path, "settlement_epoch_blocks").as_deref(),
        Some(10_000u64.to_le_bytes().as_slice())
    );
}

// ------------------------------------------------- settlement-epoch pin

#[test]
fn a_file_reopens_under_its_pinned_schedule_and_refuses_another() {
    let path = tmp("epoch-pin");
    drop(ChainStore::create(&path, EPOCH).expect("create"));
    let same = ChainStore::create(&path, EPOCH).expect("same schedule reopens");
    assert_eq!(same.settlement_epoch_blocks(), EPOCH);
    drop(same);

    let want = StoreCannot::SettlementEpochMismatch {
        pinned: EPOCH,
        session: OTHER_EPOCH,
    };
    // A 50-block schedule cannot run the production retention (`D_max` ≥
    // 50), so the session names its own — the pin check is what this test
    // is about, and it fires after the horizons are admitted.
    let other_horizons = Horizons::new(
        OTHER_EPOCH,
        BlockCount::from_raw(10),
        BlockCount::from_raw(10),
    )
    .expect("inside");
    assert!(
        matches!(
            ChainStore::with_horizons(&path, ApplyPolicy::default(), other_horizons),
            Err(StoreError::Cannot(got)) if got == want
        ),
        "a writable open under another schedule is refused"
    );
    assert!(
        matches!(
            ChainStore::create(&path, OTHER_EPOCH),
            Err(StoreError::Cannot(
                StoreCannot::RetentionNotInsideEpoch { .. }
            ))
        ),
        "the production retention does not fit a 50-block schedule; that refusal comes first"
    );
    assert!(
        matches!(
            ChainStore::open_read_only(
                &path,
                Horizons::new(OTHER_EPOCH, BlockCount::from_raw(10), BlockCount::from_raw(10)).expect("inside")
            ),
            Err(StoreError::Cannot(got)) if got == want
        ),
        "a reader interprets epoch-derived rows too, so it is refused the same way"
    );
    // The refusal is a `Cannot`, and it names the remedy.
    let msg = StoreError::from(want).to_string();
    assert!(
        msg.contains("built with settlement epochs of 10000 blocks/epoch"),
        "{msg}"
    );
    assert!(msg.contains("50 blocks/epoch"), "{msg}");
    assert!(msg.contains("fresh data directory"), "{msg}");
    // Neither refusal rewrote the pin.
    assert_eq!(
        raw_get(&path, "settlement_epoch_blocks").as_deref(),
        Some(10_000u64.to_le_bytes().as_slice())
    );
    let ro = ChainStore::open_read_only(&path, production_horizons())
        .expect("reader under the pinned schedule");
    assert_eq!(ro.settlement_epoch_blocks(), EPOCH);
    assert_eq!(ro.horizons(), production_horizons());
}

#[test]
fn a_reader_reports_the_retention_it_was_opened_with() {
    // The file records the epoch, not the retention. A reader of a
    // shortened schedule names that schedule's own retention; it does not
    // inherit `D_max`, which does not fit inside the epoch.
    let path = tmp("ro-session");
    let session = Horizons::new(
        OTHER_EPOCH,
        BlockCount::from_raw(10),
        BlockCount::from_raw(10),
    )
    .expect("inside");
    drop(ChainStore::with_horizons(&path, ApplyPolicy::default(), session).expect("create"));
    let ro = ChainStore::open_read_only(&path, session).expect("reader");
    assert_eq!(ro.horizons(), session);
    assert_eq!(ro.settlement_epoch_blocks(), OTHER_EPOCH);
}

#[test]
fn a_missing_zero_or_malformed_pin_is_corruption_not_unpinned() {
    // The C++ read `0`/absent as "unpinned" and pinned on first init. A file
    // this crate wrote is never unpinned, so each of those is SI-7.
    let path = tmp("epoch-corrupt");
    drop(ChainStore::create(&path, EPOCH).expect("create"));
    for (label, bytes) in [
        ("absent", None),
        ("zero", Some(&0u64.to_le_bytes()[..])),
        ("short", Some(&[1u8, 2][..])),
    ] {
        raw_put(&path, "settlement_epoch_blocks", bytes);
        for open in [
            ChainStore::create(&path, EPOCH).err(),
            ChainStore::open_read_only(&path, production_horizons()).err(),
        ] {
            let e = open.unwrap_or_else(|| panic!("{label}: opened a store with a bad pin"));
            assert!(
                matches!(
                    e,
                    StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
                        key: "settlement_epoch_blocks",
                        ..
                    })
                ),
                "{label}: {e}"
            );
            assert_eq!(e.class(), ErrorClass::Invariant, "{label}");
        }
    }
}

/// The `following_degraded` latch (DX-Q2 item 8) is clear on a fresh
/// store, keeps the first evidence it is given, survives a reopen, and is
/// not cleared by a later raise.
#[test]
fn the_following_degraded_latch_is_one_way_and_keeps_its_first_evidence() {
    let path = tmp("following-degraded");
    let first = FollowingDegraded {
        fork_at: shekyl_types::BlockHeight::from_raw(40),
        tip: shekyl_types::BlockHash::from_bytes([0xa1; 32]),
        work: shekyl_difficulty::CumulativeDifficulty::from_raw(101),
    };
    let later = FollowingDegraded {
        fork_at: shekyl_types::BlockHeight::from_raw(7),
        tip: shekyl_types::BlockHash::from_bytes([0xa2; 32]),
        work: shekyl_difficulty::CumulativeDifficulty::from_raw(900),
    };
    {
        let store = ChainStore::create(&path, EPOCH).expect("create");
        let snap = store.begin_read().expect("read");
        assert_eq!(
            snap.get_property::<FollowingDegradedCell>().expect("get"),
            None,
            "a fresh store's latch is clear"
        );
        drop(snap);
        let set = store
            .write(|batch| batch.raise_following_degraded(&first))
            .expect("commit");
        assert!(set, "the first evidence sets the latch");
        let again = store
            .write(|batch| batch.raise_following_degraded(&later))
            .expect("commit");
        assert!(!again, "a set latch is not raised again");
    }
    let store = ChainStore::create(&path, EPOCH).expect("the same schedule reopens");
    let snap = store.begin_read().expect("read");
    assert_eq!(
        snap.get_property::<FollowingDegradedCell>().expect("get"),
        Some(first),
        "the first evidence survives a reopen and a later raise"
    );
    drop(snap);
    drop(store);
    assert_eq!(
        raw_get(&path, FollowingDegradedCell::KEY).as_deref(),
        Some(first.encode().as_slice())
    );
}

#[test]
fn total_burned_is_a_writable_chain_state_cell() {
    let path = tmp("total-burned");
    let store = ChainStore::create(&path, EPOCH).expect("create");
    store
        .write(|batch| -> Result<(), StoreError> {
            assert_eq!(batch.get_property::<TotalBurnedCell>()?, None);
            batch.upsert_property::<TotalBurnedCell>(&AtomicUnits::from_raw(5))?;
            // The connect-side fold: checked, never saturating (SI-8 is the
            // belt `connect` binds; this is the cell it folds into).
            let next = batch
                .get_property::<TotalBurnedCell>()?
                .unwrap_or(AtomicUnits::ZERO)
                .checked_add(AtomicUnits::from_raw(7))
                .expect("no overflow in test");
            batch.upsert_property::<TotalBurnedCell>(&next)
        })
        .expect("commit");
    let snap = store.begin_read().expect("read");
    assert_eq!(
        snap.get_property::<TotalBurnedCell>().expect("get"),
        Some(AtomicUnits::from_raw(12))
    );
    drop(snap);
    drop(store);
    assert_eq!(
        raw_get(&path, "total_burned").as_deref(),
        Some(12u64.to_le_bytes().as_slice()),
        "the C++ key, LE u64"
    );
}

#[test]
fn a_fresh_store_created_under_a_stub_is_tainted_from_its_first_byte() {
    let path = tmp("seal-stubbed");
    let store = ChainStore::with_apply_policy(&path, stubbed(SLASH), EPOCH).expect("create");
    assert_eq!(store.provenance().stubbed(), FamilySet::of(SLASH));
    assert!(!store.provenance().is_parity_evidence());
    drop(store);
    assert_eq!(
        raw_get(&path, "apply_policy").as_deref(),
        Some(FamilySet::of(SLASH).encode().as_slice()),
        "persisted at seal, not first commit"
    );
}

// ------------------------------------------------------------ refusals

#[test]
fn a_different_version_is_refused_in_both_directions() {
    let path = tmp("version");
    seeded(&path, ApplyPolicy::Full);
    for other in [0_u64, SCHEMA_VERSION.get() + 1, u64::MAX] {
        raw_put(
            &path,
            "schema_version",
            Some(&SchemaVersion::new(other).encode()),
        );
        let found = SchemaVersion::new(other);
        assert!(
            matches!(
                ChainStore::create(&path, EPOCH),
                Err(StoreError::Cannot(StoreCannot::SchemaVersionMismatch { found: f, expected }))
                    if f == found && expected == SCHEMA_VERSION
            ),
            "writable reopen at v{other}"
        );
        assert!(
            matches!(
                ChainStore::open_read_only(&path, production_horizons()),
                Err(StoreError::Cannot(StoreCannot::SchemaVersionMismatch { found: f, .. })) if f == found
            ),
            "read-only reopen at v{other}"
        );
        // Refusal is a pure read: the file's cell is exactly as we left it.
        assert_eq!(
            raw_get(&path, "schema_version").as_deref(),
            Some(found.encode().as_slice()),
            "a refused open must not re-stamp the file"
        );
    }
}

#[test]
fn a_file_with_no_version_cell_is_refused_not_read_as_v1() {
    // §11.1(a): absent reads as refuse. Two shapes of absence.
    let path = tmp("absent-cell");
    seeded(&path, ApplyPolicy::Full);
    raw_put(&path, "schema_version", None);
    let before = bytes_and_mtime(&path);
    assert!(matches!(
        ChainStore::create(&path, EPOCH),
        Err(StoreError::Cannot(StoreCannot::NotAStore {
            why: NotSealed::NoSeal,
            ..
        }))
    ));
    assert_eq!(bytes_and_mtime(&path), before, "refused unwritten");
    assert!(matches!(
        ChainStore::open_read_only(&path, production_horizons()),
        Err(StoreError::Cannot(StoreCannot::SchemaVersionAbsent))
    ));

    // A redb file nothing in this crate wrote: no properties table at all.
    let foreign = tmp("foreign");
    {
        let db = redb::Database::create(&foreign).expect("foreign create");
        let txn = db.begin_write().expect("w");
        txn.open_table(PROBE).expect("some other table");
        txn.commit().expect("c");
    }
    let before = bytes_and_mtime(&foreign);
    assert!(matches!(
        ChainStore::create(&foreign, EPOCH),
        Err(StoreError::Cannot(StoreCannot::NotAStore {
            why: NotSealed::NoSeal,
            ..
        }))
    ));
    // Judged on a read-only open: a writable one would have written the
    // engine's allocator state into the file as it closed.
    assert_eq!(bytes_and_mtime(&foreign), before, "refused unwritten");
    assert!(matches!(
        ChainStore::open_read_only(&foreign, production_horizons()),
        Err(StoreError::Cannot(StoreCannot::SchemaVersionAbsent))
    ));
    assert!(
        raw_get(&foreign, "schema_version").is_none(),
        "refusing must not seal a foreign file"
    );
}

/// A cleanly shut-down file with redb's recovery bit set is `RepairAborted`
/// from the read-only door, and the writable open returns the probe row.
///
/// Mapping that error to a hard refusal fails this test. The read-only
/// door is the precondition: a writable open that never saw `RepairAborted`
/// is not this path. Shortening the file does not construct it.
#[test]
fn a_recovery_bit_reopens_the_probe_row() {
    let path = tmp("repair");
    seeded(&path, ApplyPolicy::Full);
    mark_recovery_required(&path);
    assert!(
        read_only_open_is_repair_aborted(&path),
        "the bit is the repair arm"
    );
    assert!(
        matches!(
            ChainStore::open_read_only(&path, production_horizons()),
            Err(StoreError::Engine(EngineError::Open(
                redb::DatabaseError::RepairAborted
            )))
        ),
        "the read-only door returns the engine's repair arm"
    );
    let store = ChainStore::create(&path, EPOCH).expect("repair");
    assert_eq!(super::store_tests::probe_val(&store, "k"), Some(1));
}

/// A newer layout that also needs repair is still a mismatch, and the
/// probe row survives it. Red if the repair refusal deletes the file or
/// drops the row. The bytes change: the repair runs before the mismatch
/// is known.
#[test]
fn a_newer_layout_that_needs_repair_is_refused_and_the_probe_remains() {
    let path = tmp("repair-newer");
    seeded(&path, ApplyPolicy::Full);
    let newer = SchemaVersion::new(SCHEMA_VERSION.get() + 1);
    raw_put(&path, "schema_version", Some(&newer.encode()));
    mark_recovery_required(&path);
    assert!(
        read_only_open_is_repair_aborted(&path),
        "the bit is the repair arm"
    );
    match ChainStore::create(&path, EPOCH) {
        Err(StoreError::Cannot(StoreCannot::SchemaVersionMismatch { found, expected })) => {
            assert_eq!((found, expected), (newer, SCHEMA_VERSION));
        }
        other => panic!("a newer layout is a mismatch, got {other:?}"),
    }
    raw_put(&path, "schema_version", Some(&SCHEMA_VERSION.encode()));
    let store = ChainStore::create(&path, EPOCH).expect("the repaired file reopens");
    assert_eq!(super::store_tests::probe_val(&store, "k"), Some(1));
}

#[test]
fn a_malformed_header_cell_is_corruption_not_a_version() {
    let path = tmp("corrupt");
    seeded(&path, ApplyPolicy::Full);

    // Wrong width on the version cell.
    raw_put(&path, "schema_version", Some(&[1, 0, 0]));
    assert!(matches!(
        ChainStore::create(&path, EPOCH),
        Err(StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
            key: "schema_version",
            fault: CellFault::Undecodable(crate::codec::CodecError::Length {
                codec: "schema_version",
                expected: 8,
                actual: 3,
            }),
        }))
    ));
    raw_put(&path, "schema_version", Some(&SCHEMA_VERSION.encode()));

    // Provenance missing entirely: the seal always writes it, so this is
    // a foreign edit, not "an older file".
    raw_put(&path, "apply_policy", None);
    assert!(matches!(
        ChainStore::open_read_only(&path, production_horizons()),
        Err(StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
            key: "apply_policy",
            fault: CellFault::Absent,
        }))
    ));

    // Provenance with a bit that names no family.
    raw_put(&path, "apply_policy", Some(&[0, 0, 0, 0x80]));
    assert!(matches!(
        ChainStore::create(&path, EPOCH),
        Err(StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
            key: "apply_policy",
            fault: CellFault::Undecodable(crate::codec::CodecError::Invalid {
                codec: "family_set",
                ..
            }),
        }))
    ));
}

// ---------------------------------------------------------- provenance

#[test]
fn a_stubbed_commit_taints_the_file_and_a_full_session_cannot_clean_it() {
    let path = tmp("taint");
    seeded(&path, ApplyPolicy::Full);

    // The stubbed session: its commit widens the record and the handle's
    // view moves with it (the mirror is exact — `ChainStore::provenance`).
    let s = ChainStore::with_apply_policy(&path, stubbed(SLASH), EPOCH).expect("stubbed reopen");
    assert!(
        s.provenance().is_parity_evidence(),
        "not tainted until a commit"
    );
    let after = commit_empty(&s);
    assert_eq!(after.stubbed(), FamilySet::of(SLASH));
    drop(s);

    // A later Full session reads the file's history, not its own intent.
    let full = ChainStore::create(&path, EPOCH).expect("Full reopen");
    assert_eq!(full.apply_policy(), ApplyPolicy::Full);
    assert_eq!(full.provenance().stubbed(), FamilySet::of(SLASH));
    assert!(!full.provenance().is_parity_evidence());
    assert!(full
        .provenance()
        .artifact_stamp()
        .contains("NOT-PARITY-EVIDENCE"));
    // And committing under Full does not narrow it.
    let still = commit_empty(&full);
    assert_eq!(still.stubbed(), FamilySet::of(SLASH));
    drop(full);

    // The falsifier: a read-only handle reads the persisted policy.
    let ro = ChainStore::open_read_only(&path, production_horizons()).expect("ro");
    assert_eq!(ro.provenance().stubbed(), FamilySet::of(SLASH));
    assert_eq!(
        ro.begin_read()
            .expect("read")
            .get_property::<ApplyPolicyCell>()
            .expect("cell"),
        Some(FamilySet::of(SLASH))
    );
}

#[test]
fn taint_is_a_union_across_sessions() {
    let path = tmp("taint-union");
    seeded(&path, stubbed(BOND));
    {
        let s = ChainStore::with_apply_policy(&path, stubbed(SLASH), EPOCH).expect("reopen");
        assert_eq!(s.provenance().stubbed(), FamilySet::of(BOND), "inherits");
        let after = commit_empty(&s);
        assert_eq!(
            after.stubbed(),
            FamilySet::of(&[ArchivalFamily::Bond, ArchivalFamily::SlashLog])
        );
    }
    let ro = ChainStore::open_read_only(&path, production_horizons()).expect("ro");
    assert_eq!(
        ro.provenance().stubbed(),
        FamilySet::of(&[ArchivalFamily::Bond, ArchivalFamily::SlashLog])
    );
    assert_eq!(
        ro.provenance().artifact_stamp(),
        "apply-policy=STUBBED[archival_bond,archival_slash_log] NOT-PARITY-EVIDENCE"
    );
}

#[test]
fn an_aborted_stubbed_batch_leaves_no_taint() {
    // The taint is written inside the batch's transaction, so it goes
    // wherever the batch's rows go: nowhere, when the closure aborts.
    let path = tmp("taint-abort");
    seeded(&path, ApplyPolicy::Full);
    {
        let s = ChainStore::with_apply_policy(&path, stubbed(SLASH), EPOCH).expect("reopen");
        let result = s.write(|b| -> Result<(), TestErr> {
            probe_row(b, "x", 2)?;
            Err(TestErr::Abort)
        });
        assert_eq!(result, Err(TestErr::Abort));
        assert!(s.provenance().is_parity_evidence(), "abort");
    }
    assert!(ChainStore::open_read_only(&path, production_horizons())
        .expect("ro")
        .provenance()
        .is_parity_evidence());
}

#[test]
fn a_stubbed_commit_with_no_rows_still_taints() {
    // Conservative by design: the event is the commit under a stub, not the
    // row count. A sufficiency run that commits nothing was still a
    // sufficiency run, and the file's record errs toward "not evidence".
    let path = tmp("taint-empty");
    seeded(&path, ApplyPolicy::Full);
    let s = ChainStore::with_apply_policy(&path, stubbed(SLASH), EPOCH).expect("reopen");
    assert!(!commit_empty(&s).is_parity_evidence());
}

#[test]
fn the_taint_commits_atomically_with_the_rows() {
    // Both the probe row and the widened cell come from one commit, so a
    // snapshot sees both or neither. A snapshot begun before the commit
    // sees neither; one begun after sees both.
    let path = tmp("taint-atomic");
    seeded(&path, ApplyPolicy::Full);
    let s = ChainStore::with_apply_policy(&path, stubbed(SLASH), EPOCH).expect("reopen");
    let before = s.begin_read().expect("snapshot before");
    s.write(|b| probe_row(b, "row", 7)).expect("c");
    let after = s.begin_read().expect("snapshot after");

    assert_eq!(
        before.get_property::<ApplyPolicyCell>().expect("cell"),
        Some(FamilySet::EMPTY)
    );
    assert!(before
        .open_table(PROBE)
        .expect("probe")
        .get("row")
        .expect("get")
        .is_none());
    assert_eq!(
        after.get_property::<ApplyPolicyCell>().expect("cell"),
        Some(FamilySet::of(SLASH))
    );
    assert_eq!(
        after
            .open_table(PROBE)
            .expect("probe")
            .get("row")
            .expect("get")
            .expect("row")
            .value(),
        7
    );
}

// ------------------------------------------------------- typed cells
//
// `ProbeCell` is the crate's test-only chain-state cell, declared next to
// the sealed trait in `codec::property` because that is the only place a
// cell can be declared (the seal is the point). The real chain-state cells
// land with the surfaces that write them.

#[test]
fn a_chain_state_cell_round_trips_through_the_typed_surface() {
    let path = tmp("typed-cell");
    let store = ChainStore::create(&path, EPOCH).expect("create");
    store
        .write(|batch| -> Result<(), StoreError> {
            assert_eq!(batch.get_property::<ProbeCell>()?, None);
            batch.upsert_property::<ProbeCell>(&0x0102_0304_0506_0708)?;
            assert_eq!(
                batch.get_property::<ProbeCell>()?,
                Some(0x0102_0304_0506_0708),
                "a batch sees its own write"
            );
            Ok(())
        })
        .expect("c");
    let snap = store.begin_read().expect("read");
    assert_eq!(
        snap.get_property::<ProbeCell>().expect("get"),
        Some(0x0102_0304_0506_0708)
    );
    // Header cells are readable through the same surface.
    assert_eq!(
        snap.get_property::<SchemaVersionCell>().expect("get"),
        Some(SCHEMA_VERSION)
    );
    drop(snap);
    drop(store);
    // Stored under the canonical encoding — the same bytes the digest folds.
    assert_eq!(
        raw_get(&path, ProbeCell::KEY).as_deref(),
        Some(0x0102_0304_0506_0708_u64.encode().as_slice())
    );
}

#[test]
fn a_corrupt_chain_state_cell_is_refused_on_read() {
    let path = tmp("typed-corrupt");
    seeded(&path, ApplyPolicy::Full);
    raw_put(&path, ProbeCell::KEY, Some(&[1, 2, 3]));
    let store = ChainStore::open_read_only(&path, production_horizons()).expect("header is fine");
    assert!(matches!(
        store
            .begin_read()
            .expect("read")
            .get_property::<ProbeCell>(),
        Err(StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
            key: "__e1_probe_cell",
            fault: CellFault::Undecodable(_),
        }))
    ));
}

#[test]
fn a_corrupt_cell_read_through_a_batch_poisons_it() {
    // SI-7 seen through the batch, not produced by it: the closure reads
    // the bad cell, gets the violation, discards it, overwrites the cell
    // with something valid and returns Ok. The batch still does not land.
    let path = tmp("typed-corrupt-poison");
    seeded(&path, ApplyPolicy::Full);
    raw_put(&path, ProbeCell::KEY, Some(&[1, 2, 3]));
    let store = ChainStore::create(&path, EPOCH).expect("header is fine");
    let result = store.write(|batch| -> Result<(), StoreError> {
        assert!(batch.get_property::<ProbeCell>().is_err());
        batch.upsert_property::<ProbeCell>(&7)?;
        assert_eq!(
            batch.get_property::<ProbeCell>()?,
            Some(7),
            "the batch's own repair reads back inside the batch"
        );
        Ok(())
    });
    assert!(
        matches!(
            result,
            Err(StoreError::InvariantViolated(StoreInvariant::CellCorrupt {
                key: "__e1_probe_cell",
                fault: CellFault::Undecodable(_),
            }))
        ),
        "the commit refuses with the violation the closure swallowed: {result:?}"
    );
    drop(store);
    assert_eq!(
        raw_get(&path, ProbeCell::KEY).as_deref(),
        Some(&[1u8, 2, 3][..]),
        "the repair did not land: a poisoned batch aborts"
    );
}

// The write bound is the permission: `upsert_property::<SchemaVersionCell>`
// and `upsert_property::<ApplyPolicyCell>` do not compile. Pinned by the
// `compile_fail` doctests on `WriteBatch::upsert_property`.

/// The tables digest of the file at `path`, read through a raw handle: the
/// store's own digest function, over a file the store may refuse to open.
fn raw_tables_digest(path: impl AsRef<std::path::Path>) -> [u8; 32] {
    let db = redb::Database::open(path.as_ref()).expect("raw open");
    let txn = db.begin_read().expect("raw read");
    super::read::tables_digest_of(&txn).expect("digest")
}

/// The tables digest commits to rows, not layout (`tables_digest`, *Rows,
/// not layout*), on a sealed store: a file whose `schema_version` names
/// another layout digests like the one sealed under this binary's. Red if
/// `tables_digest::digests` keeps the `schema_version` row.
#[test]
fn the_tables_digest_leaves_the_schema_version_out() {
    let path = tmp("digest-schema-version");
    let store = ChainStore::create(&path, EPOCH).expect("create");
    store
        .write(|batch| probe_row(batch, "k", 1))
        .expect("commit");
    let sealed = store
        .begin_read()
        .expect("read")
        .tables_digest_v2()
        .expect("digest");
    drop(store);
    assert_eq!(
        raw_tables_digest(&path),
        sealed,
        "the raw read is the store's"
    );
    let next = SchemaVersion::new(SCHEMA_VERSION.get() + 1).encode();
    raw_put(&path, SchemaVersionCell::KEY, Some(&next));
    assert_eq!(raw_tables_digest(&path), sealed, "a layout bump alone");
    // The control: any other property is a row, and moves it.
    raw_put(
        &path,
        TotalBurnedCell::KEY,
        Some(&AtomicUnits::from_raw(9).encode()),
    );
    assert_ne!(raw_tables_digest(&path), sealed, "a chain-state property");
}

/// A sealed store holds every catalogued table, most of them empty; a file
/// without one of the empty tables, as a store sealed before the table was
/// catalogued would be, digests alike. Red if `TablesDigest::table` absorbs
/// a table with no rows.
#[test]
fn the_tables_digest_does_not_see_an_empty_table() {
    let path = tmp("digest-empty-table");
    seeded(&path, ApplyPolicy::Full);
    let sealed = raw_tables_digest(&path);
    {
        let db = redb::Database::open(&path).expect("raw open");
        let txn = db.begin_write().expect("raw write");
        assert!(
            txn.delete_table(crate::schema::ARCHIVAL_BUNDLE_FILED)
                .expect("delete"),
            "the seal created the table"
        );
        txn.commit().expect("raw commit");
    }
    assert_eq!(raw_tables_digest(&path), sealed, "an empty table gone");
    // The control: a row in that table moves it.
    {
        let db = redb::Database::open(&path).expect("raw open");
        let txn = db.begin_write().expect("raw write");
        {
            let mut t = txn
                .open_table(crate::schema::ARCHIVAL_BUNDLE_FILED)
                .expect("raw table");
            let mark = crate::codec::FiledMark {
                hash: shekyl_types::PrunableHash::from_bytes([7; 32]),
                residence: crate::codec::BundleResidence::FIRST,
            }
            .encoded();
            t.insert(3u64, mark.as_encoded()).expect("raw insert");
        }
        txn.commit().expect("raw commit");
    }
    assert_ne!(raw_tables_digest(&path), sealed, "a row in it");
}
