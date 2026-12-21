// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How a path becomes a [`ChainStore`].
//!
//! A path with nothing at it gets a whole store: the sealed header is
//! committed to a store in memory, and its bytes are put in place by a step
//! the system refuses when anything is at the destination
//! ([`shekyl_os_account::private_file::create_whole`]). A kill or a power
//! loss at any point leaves no chain file or a complete one. From there a
//! new file is opened as any existing one is.
//!
//! An existing file is screened on a read-only open, then claimed with a
//! writable one. redb opens read-only only by path, so the two opens cannot
//! share a descriptor. The writable open records the engine's allocator
//! state when it closes, which is why a refusal has to happen on the
//! read-only open: a refusal of that open writes nothing to the inode it
//! judged. A directory entry replaced between the two opens is a different
//! file, and dropping the refused writable open writes the inode that open
//! took. The creation lock is held from before the file is looked for until
//! the engine holds it ([`crate::creation::PathGuard`]).
//!
//! [`GenesisAdmission`] says whether that read-only screen also admits
//! the file against a genesis pin. The unpinned doors do not read the
//! chain body. [`ChainStore::with_genesis`](super::ChainStore::with_genesis)
//! does, on this screen and again on the handle the writable open returns,
//! because the file can change between the two opens.

use std::path::Path;

use redb::backends::FileBackend;
use redb::{Database, ReadableDatabase};
use shekyl_chain_rules::{AtHeight, GenesisPin};
use shekyl_os_account::private_file::{self, Access, CreateError, Durability};
use shekyl_store_image::new_store_bytes;
use shekyl_types::BlockHeight;

use super::chain_reads::{self, ReadFault};
use super::progress::IoReports;
use super::{
    header, ChainStore, EngineError, Horizons, NotSealed, OpenProgress, OpenStep, StoreCannot,
    StoreError, CACHE_SIZE,
};
use crate::apply_policy::ApplyPolicy;
use crate::backend::Gated;
use crate::codec::SettlementEpochBlocks;
use crate::creation::{look, open_is_foreign, Look, PathGuard, StoreCheck};
use crate::provenance::Provenance;

/// Whether this open admits the chain against a genesis pin.
///
/// [`Unpinned`](Self::Unpinned) verifies the header and does not read the
/// body. [`Pinned`](Self::Pinned) admits `genesis` on that same read.
/// `GenesisPin::NONE` pins nothing: the comparison still runs, and a tip
/// the snapshot cannot read is a fault.
#[derive(Clone, Copy)]
pub(super) enum GenesisAdmission<'a> {
    /// [`ChainStore::with_horizons`](super::ChainStore::with_horizons) and
    /// the doors that call it.
    Unpinned,
    /// [`ChainStore::with_genesis`](super::ChainStore::with_genesis).
    Pinned(&'a GenesisPin),
}

/// CEN-E5 over one read transaction.
///
/// `Ok` agrees, including an empty chain and a pin that names nothing. A
/// contradiction is [`StoreCannot::ForeignGenesis`]. A read that cannot
/// answer is that read's error. The comparison is
/// [`GenesisPin::conflict`]: this read supplies block 0, and a hole below
/// the tip is that read's fault.
///
/// # Errors
///
/// [`StoreCannot::ForeignGenesis`] when block 0 is not the pinned genesis.
/// A fault from the tip or the block read passes through: a fault is not
/// agreement and not a pin mismatch.
pub(super) fn admit_genesis(
    txn: &redb::ReadTransaction,
    genesis: &GenesisPin,
) -> Result<(), StoreError> {
    let tip = chain_reads::tip_of(txn).map_err(ReadFault::into_plain)?;
    let recorded = match tip {
        None => None,
        Some(tip) => {
            let at = chain_reads::info_at(txn, Some(&tip), BlockHeight::ZERO.to_raw())
                .map_err(ReadFault::into_plain)?;
            Some(match at {
                AtHeight::Recorded(info) => info.hash,
                AtHeight::AboveTip => unreachable!("a recorded tip means block 0 is a block"),
            })
        }
    };
    match genesis.conflict(recorded) {
        None => Ok(()),
        Some(conflict) => Err(StoreCannot::ForeignGenesis(conflict).into()),
    }
}

/// Create or open `path`.
///
/// # Errors
///
/// [`StoreCannot::EmptyApplyStub`] if the policy stubs no families —
/// checked before the path is touched. [`create`]'s errors when nothing is
/// at the path, and [`open_existing`]'s.
pub(super) fn open_at(
    path: &Path,
    apply_policy: ApplyPolicy,
    horizons: Horizons,
    admission: GenesisAdmission<'_>,
    progress: &OpenProgress,
) -> Result<ChainStore, StoreError> {
    let epoch = horizons.epoch();
    apply_policy
        .reject_empty_stub()
        .map_err(|crate::apply_policy::EmptyApplyStub| StoreCannot::EmptyApplyStub)?;
    let _guard = PathGuard::acquire(path)
        .map_err(|error| EngineError::Open(redb::DatabaseError::Storage(error.into())))?;
    let mut builder = redb::Builder::new();
    builder.set_cache_size(CACHE_SIZE);
    // Only the writable open of an existing file repairs: a new store's
    // bytes were closed cleanly, and a read-only open refuses a file to
    // repair.
    let repairs = progress.clone();
    builder.set_repair_callback(move |session| {
        repairs.report(OpenStep::Repair {
            done: session.progress(),
        });
    });
    if !private_file::created_file(path).map_err(EngineError::Place)? {
        create(&builder, path, apply_policy, epoch, progress)?;
    }
    let (db, provenance) = open_existing(&builder, path, epoch, admission, progress)?;
    Ok(ChainStore::opened(db, apply_policy, horizons, provenance))
}

/// Put a new sealed store at `path`, whole and readable by this account
/// alone. A file that appeared there first is left as it is, for the open
/// that follows to judge.
///
/// # Errors
///
/// [`EngineError::Build`] or the seal's error when the store could not be
/// built in memory, with nothing written; [`EngineError::Place`] when its
/// bytes could not be put in place, or were and the directory could not be
/// synced.
fn create(
    builder: &redb::Builder,
    path: &Path,
    policy: ApplyPolicy,
    epoch: SettlementEpochBlocks,
    progress: &OpenProgress,
) -> Result<(), StoreError> {
    let bytes = new_store_bytes(builder, |db| {
        seal_new(db, policy, epoch).map_err(Unbuilt::Seal)
    })
    .map_err(|unbuilt| match unbuilt {
        Unbuilt::Engine(error) => EngineError::Build(error).into(),
        Unbuilt::Seal(error) => error,
    })?;
    match private_file::create_whole(path, &bytes, Access::OwnerOnly) {
        Ok(Durability::Durable) | Err(CreateError::Exists(_)) => Ok(()),
        Ok(Durability::Unconfirmed(why)) => {
            progress.report(OpenStep::CreateUnconfirmed(why));
            Ok(())
        }
        Err(CreateError::Commit(error)) => Err(EngineError::Place(error).into()),
    }
}

/// Why a new store's bytes could not be built: the engine's refusal of the
/// storage in memory, or the seal's own error.
enum Unbuilt {
    Engine(redb::Error),
    Seal(StoreError),
}

impl From<redb::Error> for Unbuilt {
    fn from(error: redb::Error) -> Self {
        Self::Engine(error)
    }
}

/// Open the file at `path`, which [`open_at`] found or made.
///
/// The read-only open is the refusal filter. [`filter_readable`] rejects
/// a file with nothing written. `RepairAborted` is not a refusal: a
/// read-only open returns it before any table read when the file needs
/// recovery, and only the writable open repairs it. That open writes the
/// repaired header before it returns the handle, so the repair is in
/// place — this is the power-loss restart. Pin admission for that file
/// is the one on the handle [`open_at`] returns — the body cannot be
/// read until the repair has run. A refusal after the repair leaves the
/// recorded blocks in the file. The provenance is read on the writable
/// handle, not the filter's. [`open_at`] holds the creation lock for the
/// whole decision. Each read and write of the file until this returns is
/// reported to `progress`.
///
/// # Errors
///
/// [`StoreCannot::NotAStore`] for a file that is not a sealed store, left
/// byte for byte; the header refusals of [`header::verify`]; the engine's
/// open errors; and, when `admission` is [`GenesisAdmission::Pinned`], the
/// pin refusals of [`admit_genesis`].
fn open_existing(
    builder: &redb::Builder,
    path: &Path,
    epoch: SettlementEpochBlocks,
    admission: GenesisAdmission<'_>,
    progress: &OpenProgress,
) -> Result<(Database, Provenance), StoreError> {
    match judge_look(
        look(builder, path).map_err(look_fault)?,
        path,
        epoch,
        admission,
    )? {
        StoreCheck::Absent => return Err(vanished()),
        StoreCheck::Admitted | StoreCheck::NeedsRepair => {}
    }
    let (reports, _armed) = progress.gate();
    let db = open_through(builder, path, reports).map_err(|error| refused_open(path, error))?;
    let txn = db.begin_read().map_err(EngineError::BeginRead)?;
    let provenance = verified_header(&txn, path, epoch)?;
    Ok((db, provenance))
}

/// The writable open of the existing file at `path`, its reads and writes
/// reported through `reports`.
///
/// redb takes a backend only through `create_with_backend`, so the file is
/// opened here as `Builder::open` opens it, read and write, and handed to
/// the engine. The two differ in one thing: `create_with_backend`
/// initializes an empty file, which `Builder::open` refuses. So an empty
/// file is refused first, on the handle the engine is given, in
/// `Builder::open`'s own words.
pub(super) fn open_through(
    builder: &redb::Builder,
    path: &Path,
    reports: IoReports,
) -> Result<Database, redb::DatabaseError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    if file.metadata()?.len() == 0 {
        return Err(redb::DatabaseError::Storage(redb::StorageError::Io(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Database file is empty and creating a new database was not requested",
            ),
        )));
    }
    builder.create_with_backend(Gated::new(FileBackend::new(file)?, reports))
}

/// The read-only check of the chain file at `path`: [`judge_look`] over
/// the one [`look`] the open also takes, then whether the open could claim
/// the file. Writes nothing and holds no lock past its return.
pub(super) fn check_at(
    path: &Path,
    horizons: Horizons,
    admission: GenesisAdmission<'_>,
) -> Result<StoreCheck, StoreError> {
    let mut builder = redb::Builder::new();
    builder.set_cache_size(CACHE_SIZE);
    let judged = judge_look(
        look(&builder, path).map_err(look_fault)?,
        path,
        horizons.epoch(),
        admission,
    )?;
    Ok(judged.claimable_at(path).map_err(EngineError::Open)?)
}

/// What a [`Look`] at the chain file decides: the refusals the file's
/// header settles are the `Err` (a file that is not a sealed store, the
/// engine's own refusal, and [`filter_readable`]'s on a readable one), the
/// rest the write the open makes. The one decision [`check_at`] and [`open_existing`] share.
fn judge_look(
    found: Look,
    path: &Path,
    epoch: SettlementEpochBlocks,
    admission: GenesisAdmission<'_>,
) -> Result<StoreCheck, StoreError> {
    match found {
        Look::Absent => Ok(StoreCheck::Absent),
        Look::Readable(read_only) => {
            filter_readable(&read_only, path, epoch, admission)?;
            Ok(StoreCheck::Admitted)
        }
        Look::NeedsRepair => Ok(StoreCheck::NeedsRepair),
        Look::Foreign(refused) | Look::Refused(refused) => Err(refused_open(path, refused)),
    }
}

/// The engine's refusal to open the file at `path`: bytes it does not read
/// as a database are not a store, and anything else is the engine's failure.
fn refused_open(path: &Path, refused: redb::DatabaseError) -> StoreError {
    if open_is_foreign(&refused) {
        not_a_store(path, NotSealed::Unreadable(refused.to_string()))
    } else {
        EngineError::Open(refused).into()
    }
}

/// The refusal of the file at `path`, which is not a sealed store.
fn not_a_store(path: &Path, why: NotSealed) -> StoreError {
    StoreCannot::NotAStore {
        path: path.to_path_buf(),
        why,
    }
    .into()
}

/// The look's own fault: the directory entry could not be read.
fn look_fault(error: std::io::Error) -> EngineError {
    EngineError::Open(redb::DatabaseError::Storage(error.into()))
}

/// The file [`open_at`] found or made was gone by the look.
fn vanished() -> StoreError {
    look_fault(std::io::Error::from(std::io::ErrorKind::NotFound)).into()
}

/// One read of a database the read-only open returned.
///
/// The header is verified, and a pinned open admits its genesis before this
/// read ends, so the database can be dropped — releasing the shared lock
/// — before the writable open.
fn filter_readable(
    db: &impl ReadableDatabase,
    path: &Path,
    epoch: SettlementEpochBlocks,
    admission: GenesisAdmission<'_>,
) -> Result<(), StoreError> {
    let txn = db.begin_read().map_err(EngineError::BeginRead)?;
    verified_header(&txn, path, epoch)?;
    if let GenesisAdmission::Pinned(genesis) = admission {
        admit_genesis(&txn, genesis)?;
    }
    Ok(())
}

/// [`header::verify`], with a database no seal was committed to named as the
/// file at `path` it is.
fn verified_header(
    txn: &redb::ReadTransaction,
    path: &Path,
    epoch: SettlementEpochBlocks,
) -> Result<Provenance, StoreError> {
    header::verify(txn, epoch).map_err(|error| match error {
        StoreError::Cannot(StoreCannot::SchemaVersionAbsent) => {
            not_a_store(path, NotSealed::NoSeal)
        }
        error => error,
    })
}

/// Seal a new database: the header, in one transaction, under the durability
/// every batch commits with.
fn seal_new(
    db: &Database,
    policy: ApplyPolicy,
    epoch: SettlementEpochBlocks,
) -> Result<(), StoreError> {
    let txn = super::arm_write(db)?;
    header::seal(&txn, policy, epoch)?;
    txn.commit().map_err(EngineError::Commit)?;
    Ok(())
}
