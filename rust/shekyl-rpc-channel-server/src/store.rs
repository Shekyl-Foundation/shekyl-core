// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The enrolled set (RT-O34; `RPC_CHANNEL.md` §5): a redb store of its own
//! in the server's data directory, owned by the RPC channel, changed only
//! through the host's enrollment methods and the console key's reset. There
//! is no file to edit behind the server's back.
//!
//! The file is the account's alone, as the channel's key files are
//! ([`crate::files::create_private`]): created owner-only on a first start
//! and refused, never repaired, when another account can read it. It is
//! created whole: its first bytes are a complete store with both tables
//! ([`shekyl_store_image`]), put in place in one step that never replaces a
//! file, so a first start killed at any point leaves no store or a complete
//! one (Rick, 2026-12-19). An open never makes a store out of a file it
//! finds, an empty one included.
//!
//! One record per client fingerprint: its ceiling as expanded grants (never
//! a preset's name, IG-Q87), when it was enrolled, and by whom. The console
//! key, a service's, is not an enrollment: it sits in a cell of its own and
//! is never listed, set or removed through the enrollment methods.

use std::path::{Path, PathBuf};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use shekyl_os_account::private_file;
use shekyl_store_image::new_store_bytes;

use crate::ConsoleKey as _;

use crate::files::Program;
use crate::sessions::Changing;
use crate::Grants;

/// The store's file in the data directory.
pub const STORE_FILE: &str = "rpc-enrollments.redb";

/// Fingerprint → [`Enrollment::to_bytes`].
const ENROLLMENTS: TableDefinition<'static, &[u8; 32], &[u8]> = TableDefinition::new("enrollments");

/// The width of a cell in [`SINGLES`]. The console fingerprint fills it;
/// the reset note uses the first [`RESET_NOTE_LEN`] bytes.
const SINGLE_CELL: usize = 32;

/// The console key's fingerprint, under [`CONSOLE`].
const SINGLES: TableDefinition<'static, &str, &[u8; SINGLE_CELL]> = TableDefinition::new("singles");
const CONSOLE: &str = "console";
/// Set by the console key's reset, read and cleared by the next start,
/// which logs it (§5): the first 8 bytes are when, in seconds since the
/// Unix epoch, little-endian.
const CONSOLE_RESET: &str = "console-reset";

/// A record's first byte: its version (rule 142's discipline for persisted
/// state: a change of shape is a new version, refused by an older reader).
pub const RECORD_VERSION: u8 = 1;

/// Who enrolled a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enroller<C> {
    /// The server's owner, by a way in that is the machine's own: for the
    /// daemon, its owner's socket or pipe.
    Host,
    /// The console key, for a program that has one.
    Console(C),
    /// An enrolled client, by its fingerprint.
    Client([u8; 32]),
}

/// A client's fingerprint and its enrollment.
pub type Enrolled<G> = ([u8; 32], Enrollment<G>);

/// A record's length: its version, the ceiling's bits, when, the kind of
/// enroller and who.
const ENROLLMENT_LEN: usize = 1 + 2 + 8 + 1 + 32;

/// One enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enrollment<G: Grants> {
    /// The ceiling, expanded.
    pub ceiling: G,
    /// When, in seconds since the Unix epoch.
    pub enrolled_at: u64,
    /// By whom.
    pub by: Enroller<G::Console>,
}

impl<G: Grants> Enrollment<G> {
    fn to_bytes(self) -> [u8; ENROLLMENT_LEN] {
        let mut out = [0u8; ENROLLMENT_LEN];
        out[0] = RECORD_VERSION;
        out[1..3].copy_from_slice(&self.ceiling.bits().to_le_bytes());
        out[3..11].copy_from_slice(&self.enrolled_at.to_le_bytes());
        let (kind, who) = match self.by {
            Enroller::Host => (0, [0u8; 32]),
            Enroller::Console(_) => (1, [0u8; 32]),
            Enroller::Client(fingerprint) => (2, fingerprint),
        };
        out[11] = kind;
        out[12..].copy_from_slice(&who);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        let corrupt = || StoreError::Corrupt;
        if bytes.len() != ENROLLMENT_LEN || bytes[0] != RECORD_VERSION {
            return Err(corrupt());
        }
        let ceiling = G::from_bits(u16::from_le_bytes([bytes[1], bytes[2]])).ok_or_else(corrupt)?;
        let enrolled_at = u64::from_le_bytes(bytes[3..11].try_into().map_err(|_| corrupt())?);
        let who: [u8; 32] = bytes[12..].try_into().map_err(|_| corrupt())?;
        let by = match bytes[11] {
            0 => Enroller::Host,
            1 => Enroller::Console(G::Console::HELD.ok_or_else(corrupt)?),
            2 => Enroller::Client(who),
            _ => return Err(corrupt()),
        };
        Ok(Self {
            ceiling,
            enrolled_at,
            by,
        })
    }
}

/// Why the store could not answer.
#[derive(Debug)]
pub enum StoreError {
    /// The store's file is exposed, or could not be created or read.
    File(crate::files::FileRefused),
    /// The file at this path is not a store redb reads, and why: it is
    /// damaged, empty, or not a store. The program is who the line says
    /// makes a new store.
    NotAStore(PathBuf, String, Program),
    /// redb refused.
    Db(String),
    /// A record this build does not read.
    Corrupt,
    /// The store holds a console key's cell, and this program has no
    /// console key: the file is another program's.
    ConsoleCell(PathBuf, Program),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(e) => write!(f, "the enrollment store: {e}"),
            Self::NotAStore(path, why, program) => write!(
                f,
                "the enrollment store at {} cannot be read ({why}); it was left as it is. To \
                 start without it, delete that file, and also {} if there is one (its record was in \
                 the store): the {noun} makes new ones, and each client must be enrolled again",
                path.display(),
                path.with_file_name(crate::files::CONSOLE_KEY_FILE).display(),
                noun = program.noun(),
            ),
            Self::Db(e) => write!(f, "the enrollment store: {e}"),
            Self::Corrupt => {
                f.write_str("the enrollment store holds a record this build does not read")
            }
            Self::ConsoleCell(path, program) => write!(
                f,
                "the enrollment store at {} holds a console key, and the {} has none: the file \
                 is another program's. It was left as it is",
                path.display(),
                program.noun(),
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<redb::Error> for StoreError {
    fn from(error: redb::Error) -> Self {
        db_err(error)
    }
}

/// What redb decides on the store's file, read-only: the one decision
/// [`Store::check`] and [`Store::open`] share. A file redb must repair
/// first is the writable open's to repair. Anything else redb will not open
/// is refused, an empty file included, and so is a file holding either
/// table under another type. For a program with no console key, so is a
/// file that holds a console key's cell: it is read here, before anything
/// opens the file for writing, so the refused file is left as it is.
fn judge_file<G: Grants>(path: &Path, program: Program) -> Result<(), StoreError> {
    match redb::Builder::new().open_read_only(path) {
        Ok(read_only) => {
            let txn = read_only.begin_read().map_err(db_err)?;
            table_fits(txn.open_table(ENROLLMENTS).map(drop))?;
            match txn.open_table(SINGLES) {
                Ok(singles) => {
                    if G::Console::HELD.is_none() && holds_console_cell(&singles)? {
                        return Err(StoreError::ConsoleCell(path.to_path_buf(), program));
                    }
                    Ok(())
                }
                Err(refused) => table_fits(Err(refused)),
            }
        }
        Err(redb::DatabaseError::RepairAborted) => Ok(()),
        Err(redb::DatabaseError::Storage(why)) if is_not_a_store(&why) => Err(
            StoreError::NotAStore(path.to_path_buf(), why.to_string(), program),
        ),
        Err(refused) => Err(db_err(refused)),
    }
}

/// Whether either of the console key's cells is written.
fn holds_console_cell(
    singles: &impl ReadableTable<&'static str, &'static [u8; SINGLE_CELL]>,
) -> Result<bool, StoreError> {
    Ok(singles.get(CONSOLE).map_err(db_err)?.is_some()
        || singles.get(CONSOLE_RESET).map_err(db_err)?.is_some())
}

/// Whether redb's refusal is about the file's contents (its magic number, an
/// empty file, a header that does not add up), not about reading it.
fn is_not_a_store(refused: &redb::StorageError) -> bool {
    match refused {
        redb::StorageError::Corrupted(_) => true,
        redb::StorageError::Io(error) => error.kind() == std::io::ErrorKind::InvalidData,
        _ => false,
    }
}

/// Make both tables, when they are not there.
fn make_tables(db: &Database) -> Result<(), StoreError> {
    let txn = db.begin_write().map_err(db_err)?;
    txn.open_table(ENROLLMENTS).map_err(db_err)?;
    txn.open_table(SINGLES).map_err(db_err)?;
    txn.commit().map_err(db_err)
}

/// A table's read-only open, judged: an absent table is the writable open's
/// to create, and any other refusal (a table of another type) is the store's.
fn table_fits(opened: Result<(), redb::TableError>) -> Result<(), StoreError> {
    match opened {
        Ok(()) | Err(redb::TableError::TableDoesNotExist(_)) => Ok(()),
        Err(refused) => Err(db_err(refused)),
    }
}

fn db_err(e: impl std::fmt::Display) -> StoreError {
    StoreError::Db(e.to_string())
}

/// What [`Store::remove`] did under the session index's lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The enrollment record was present, and is gone.
    pub enrollment: bool,
    /// Live sessions of that fingerprint, closed with the record.
    pub sessions: usize,
}

/// The enrolled set.
pub struct Store<G: Grants> {
    db: Database,
    /// The vocabulary the ceilings are read in.
    grants: std::marker::PhantomData<fn() -> G>,
}

impl<G: Grants> Store<G> {
    /// Open the store in `data_dir`, creating it whole and owner-only on a
    /// first start. The caller holds the data directory's lock.
    ///
    /// # Errors
    ///
    /// [`StoreError::File`] when its file is exposed or cannot be made;
    /// [`StoreError::NotAStore`] when the file there is not a store, an
    /// empty file included, which is left as it is; [`StoreError::Db`] when
    /// redb cannot open it; [`StoreError::ConsoleCell`] when the program
    /// has no console key and the store holds one's cell.
    pub fn open(data_dir: &Path, program: Program) -> Result<Self, StoreError> {
        let path = data_dir.join(STORE_FILE);
        if private_file::created_file(&path)
            .map_err(|e| StoreError::File(crate::files::FileRefused::from_commit(e, program)))?
        {
            private_file::check_private(&path).map_err(|e| {
                StoreError::File(crate::files::FileRefused::from_private(e, program))
            })?;
        } else {
            let bytes = new_store_bytes(&redb::Builder::new(), make_tables)?;
            crate::files::create_private(&path, &bytes, program).map_err(StoreError::File)?;
        }
        judge_file::<G>(&path, program)?;
        let db = Database::open(&path).map_err(db_err)?;
        make_tables(&db)?;
        let store = Self {
            db,
            grants: std::marker::PhantomData,
        };
        // The read-only judgment could not read a file redb had to repair
        // first. That one is read here, after the repair.
        let txn = store.db.begin_read().map_err(db_err)?;
        let singles = txn.open_table(SINGLES).map_err(db_err)?;
        if G::Console::HELD.is_none() && holds_console_cell(&singles)? {
            return Err(StoreError::ConsoleCell(path, program));
        }
        drop((singles, txn));
        Ok(store)
    }

    /// The read-only check of the store in `data_dir`: what
    /// [`open`](Self::open) refuses on the file itself, with nothing written
    /// (a writable open rewrites redb's header even when nothing else
    /// changes). A server checks every store this way before it opens any.
    /// An absent file passes (the open creates it), as does one redb must
    /// repair first (only a writable open can). A file the open could not
    /// write is refused; the probe opens it without creating, truncating or
    /// changing it.
    ///
    /// # Errors
    ///
    /// [`StoreError::File`] when the file is exposed, or cannot be read or
    /// written; [`StoreError::NotAStore`] or [`StoreError::Db`] when redb
    /// refuses it.
    pub fn check(data_dir: &Path, program: Program) -> Result<(), StoreError> {
        let path = data_dir.join(STORE_FILE);
        if crate::files::existing_private_store(&path, program).map_err(StoreError::File)? {
            judge_file::<G>(&path, program)?;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| StoreError::File(crate::files::FileRefused::Io(path.clone(), e)))?;
        }
        Ok(())
    }

    /// The enrollment of `fingerprint`, if there is one.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn get(&self, fingerprint: &[u8; 32]) -> Result<Option<Enrollment<G>>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(ENROLLMENTS).map_err(db_err)?;
        table
            .get(fingerprint)
            .map_err(db_err)?
            .map(|value| Enrollment::from_bytes(value.value()))
            .transpose()
    }

    /// Every enrollment, by fingerprint.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn list(&self) -> Result<Vec<Enrolled<G>>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(ENROLLMENTS).map_err(db_err)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(db_err)? {
            let (key, value) = entry.map_err(db_err)?;
            out.push((*key.value(), Enrollment::from_bytes(value.value())?));
        }
        Ok(out)
    }

    /// Write `enrollment` for `fingerprint`, replacing any. `held` is the
    /// session index's lock: a session registering at the same moment sees
    /// this write or is seen by it. The console key's cell is
    /// [`Self::commit_console`], which runs before the server serves.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn put(
        &self,
        held: &Changing<'_>,
        fingerprint: &[u8; 32],
        enrollment: Enrollment<G>,
    ) -> Result<(), StoreError> {
        held.held();
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(ENROLLMENTS).map_err(db_err)?;
            table
                .insert(fingerprint, enrollment.to_bytes().as_slice())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)
    }

    /// Remove `fingerprint`'s enrollment and close every session it holds.
    /// Both happen under `held`, and the sessions close only after the
    /// record's removal has committed.
    ///
    /// # Errors
    ///
    /// [`StoreError`]. The sessions stay open when the commit fails.
    pub fn remove(
        &self,
        held: &mut Changing<'_>,
        fingerprint: &[u8; 32],
    ) -> Result<Removal, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let enrollment = {
            let mut table = txn.open_table(ENROLLMENTS).map_err(db_err)?;
            let removed = table.remove(fingerprint).map_err(db_err)?.is_some();
            removed
        };
        txn.commit().map_err(db_err)?;
        let sessions = held.close(fingerprint);
        Ok(Removal {
            enrollment,
            sessions,
        })
    }

    /// The console key's fingerprint, when this server has one. A program
    /// with no console key has none: its store opens only with the cell
    /// unwritten, and nothing of its type can write it.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn console(&self) -> Result<Option<[u8; 32]>, StoreError> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(SINGLES).map_err(db_err)?;
        Ok(table.get(CONSOLE).map_err(db_err)?.map(|v| *v.value()))
    }
}

/// The console key's cell, for a program that has a console key. A store
/// in a vocabulary with [`crate::NoConsole`] has none of these.
impl<G: Grants<Console = crate::Keyed>> Store<G> {
    /// Record `fingerprint` as the console key and, when `reset_at` is set,
    /// the reset note, in one transaction.
    ///
    /// This is the cell's only write. The private half is the journal the
    /// host's console install renames after this commit; a fingerprint
    /// with no key file is not a console key the next start will adopt.
    /// `None` leaves a reset note already stored untouched, which is a
    /// first key.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn commit_console(
        &self,
        fingerprint: &[u8; 32],
        reset_at: Option<u64>,
    ) -> Result<(), StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(SINGLES).map_err(db_err)?;
            table.insert(CONSOLE, fingerprint).map_err(db_err)?;
            if let Some(at) = reset_at {
                table
                    .insert(CONSOLE_RESET, &reset_note(at))
                    .map_err(db_err)?;
            }
        }
        txn.commit().map_err(db_err)
    }

    /// When the console key was last replaced, if no start has logged it
    /// yet; clears the note.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn take_console_reset(&self) -> Result<Option<u64>, StoreError> {
        let txn = self.db.begin_write().map_err(db_err)?;
        let at = {
            let mut table = txn.open_table(SINGLES).map_err(db_err)?;
            let at = table.remove(CONSOLE_RESET).map_err(db_err)?.map(|cell| {
                let cell = cell.value();
                let mut at = [0u8; RESET_NOTE_LEN];
                at.copy_from_slice(&cell[..RESET_NOTE_LEN]);
                u64::from_le_bytes(at)
            });
            at
        };
        txn.commit().map_err(db_err)?;
        Ok(at)
    }
}

/// The reset note's width: when, in seconds since the Unix epoch. The rest
/// of the cell stays zero.
const RESET_NOTE_LEN: usize = std::mem::size_of::<u64>();

fn reset_note(at: u64) -> [u8; SINGLE_CELL] {
    let mut cell = [0u8; SINGLE_CELL];
    cell[..RESET_NOTE_LEN].copy_from_slice(&at.to_le_bytes());
    cell
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_rpc_grants::{GrantSet, Preset};

    /// The store in the daemon's vocabulary, whose records these tests pin.
    type Store = super::Store<GrantSet>;
    type Enrollment = super::Enrollment<GrantSet>;

    const PROGRAM: Program = Program::DAEMON;

    fn opened(dir: &Path) -> Result<Store, StoreError> {
        Store::open(dir, PROGRAM)
    }

    fn checked(dir: &Path) -> Result<(), StoreError> {
        Store::check(dir, PROGRAM)
    }

    fn written(store: &Store, fingerprint: &[u8; 32], enrollment: Enrollment) {
        crate::sessions::Sessions::default()
            .change(|held| store.put(held, fingerprint, enrollment).unwrap());
    }

    fn revoked(store: &Store, fingerprint: &[u8; 32]) -> Removal {
        crate::sessions::Sessions::default().change(|held| store.remove(held, fingerprint).unwrap())
    }

    /// The store is the account's alone, as a key file is: created
    /// owner-only, and refused when another account can read it. Red edit:
    /// drop the check in `Store::open`, and the exposed store opens.
    #[cfg(unix)]
    #[test]
    fn the_store_is_the_accounts_alone_and_an_exposed_one_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_FILE);
        drop(opened(dir.path()).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(opened(dir.path()).unwrap());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            opened(dir.path()),
            Err(StoreError::File(crate::files::FileRefused::Exposed(..)))
        ));
    }

    /// A store whose table has another type is refused by the check and by
    /// the open, before either writes. Red edit: drop `table_fits` from
    /// `judge_file`, and the check admits it and the open rewrites its header.
    #[cfg(unix)]
    #[test]
    fn a_table_of_another_type_is_refused_before_anything_is_written() {
        const OTHER_TYPE: TableDefinition<'static, u64, u64> = TableDefinition::new("singles");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_FILE);
        let other = new_store_bytes(&redb::Builder::new(), |db| -> Result<(), redb::Error> {
            let txn = db.begin_write()?;
            txn.open_table(OTHER_TYPE)?;
            Ok(txn.commit()?)
        })
        .unwrap();
        private_file::write_private(&path, &other).unwrap();
        let before = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().modified().unwrap(),
        );
        assert!(matches!(checked(dir.path()), Err(StoreError::Db(_))));
        assert!(matches!(opened(dir.path()), Err(StoreError::Db(_))));
        let after = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().modified().unwrap(),
        );
        assert_eq!(after, before, "a refused store was written");
    }

    /// The check refuses exactly the file the open could not write, and
    /// leaves it as it was. An account that may write anyway (root) is
    /// admitted by both. Red edit: drop the probe from `Store::check`.
    #[cfg(unix)]
    #[test]
    fn a_store_the_open_cannot_write_is_refused_by_the_check() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_FILE);
        drop(opened(dir.path()).unwrap());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let before = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().modified().unwrap(),
        );
        let writable = std::fs::OpenOptions::new().write(true).open(&path).is_ok();
        let checked = checked(dir.path());
        assert_eq!(checked.is_ok(), writable, "{checked:?}");
        assert_eq!(
            (
                std::fs::read(&path).unwrap(),
                std::fs::metadata(&path).unwrap().modified().unwrap(),
            ),
            before,
            "the check wrote the store"
        );
        assert_eq!(opened(dir.path()).is_ok(), writable);
    }

    /// The read-only check writes nothing, whatever it finds: an absent
    /// store is not created, an opened one keeps its bytes and modification
    /// time, and a file redb will not open is refused in the open's words,
    /// unwritten. Red edit: check with `Store::open`.
    #[cfg(unix)]
    #[test]
    fn the_check_writes_nothing_and_refuses_what_the_open_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let snapshot = |path: &Path| {
            let meta = std::fs::metadata(path).unwrap();
            (std::fs::read(path).unwrap(), meta.modified().unwrap())
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_FILE);
        checked(dir.path()).expect("an absent store passes");
        assert!(!path.exists(), "the check created the store");

        drop(opened(dir.path()).unwrap());
        let before = snapshot(&path);
        checked(dir.path()).expect("an opened store passes");
        assert_eq!(snapshot(&path), before, "the check wrote the store");

        std::fs::write(&path, b"these bytes were never a redb database").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = snapshot(&path);
        let checked = checked(dir.path()).expect_err("a foreign file is refused");
        assert_eq!(snapshot(&path), before, "the check wrote a foreign file");
        let Err(opened) = opened(dir.path()) else {
            panic!("the open accepted a file the check refused");
        };
        assert_eq!(
            checked.to_string(),
            opened.to_string(),
            "the check and the open differ"
        );
    }

    /// What a first start killed at each of its steps leaves, and the next
    /// start: it opens a working store and leaves nothing beside it. The
    /// states are those of `private_file`'s create: nothing, a staged file
    /// empty, part-written or whole, the store alone, and the store under
    /// both names (the link landing, Unix). Red edit: skip `created_file`
    /// in `Store::open` and only test that the path exists, and the second
    /// name stays.
    #[test]
    fn a_start_after_a_kill_at_any_step_of_the_create_opens_a_whole_store() {
        use shekyl_os_account::private_file::Create;
        let whole = new_store_bytes(&redb::Builder::new(), make_tables).unwrap();
        let half = &whole[..whole.len() / 2];
        let staged = |dir: &Path| private_file::staged_file::<Create>(&dir.join(STORE_FILE));
        type Leave<'a> = Box<dyn Fn(&Path) + 'a>;
        let mut left: Vec<(&str, Leave<'_>)> = vec![
            ("nothing", Box::new(|_| {})),
            (
                "an empty staged file",
                Box::new(|dir| private_file::write_private(&staged(dir), &[]).unwrap()),
            ),
            (
                "a part-written staged file",
                Box::new(|dir| private_file::write_private(&staged(dir), half).unwrap()),
            ),
            (
                "a whole staged file",
                Box::new(|dir| private_file::write_private(&staged(dir), &whole).unwrap()),
            ),
            (
                "the store",
                Box::new(|dir| {
                    private_file::write_private(&dir.join(STORE_FILE), &whole).unwrap();
                }),
            ),
        ];
        if cfg!(unix) {
            left.push((
                "the store under both names",
                Box::new(|dir| {
                    private_file::write_private(&dir.join(STORE_FILE), &whole).unwrap();
                    std::fs::hard_link(dir.join(STORE_FILE), staged(dir)).unwrap();
                }),
            ));
        }
        for (what, leave) in left {
            let dir = tempfile::tempdir().unwrap();
            leave(dir.path());
            checked(dir.path()).unwrap_or_else(|e| panic!("{what}: the check: {e}"));
            let store = opened(dir.path()).unwrap_or_else(|e| panic!("{what}: {e}"));
            store.commit_console(&[3u8; 32], None).unwrap();
            drop(store);
            assert!(!staged(dir.path()).exists(), "{what}: a staged file stayed");
            let store = opened(dir.path()).unwrap_or_else(|e| panic!("{what}, again: {e}"));
            assert_eq!(store.console().unwrap(), Some([3u8; 32]), "{what}");
        }
    }

    /// A file at the store's path that is not a store, empty or not, is
    /// refused by the check and the open in the same words, which name the
    /// file and what to do, and is left byte-identical. Red edit: admit an
    /// empty file in `judge_file`, and the check passes it.
    #[test]
    fn a_file_that_is_not_a_store_is_refused_and_left_as_it_is() {
        let zeros = vec![0u8; 73_728];
        for bytes in [&[][..], b"never a store", &zeros] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(STORE_FILE);
            private_file::write_private(&path, bytes).unwrap();
            let checked = checked(dir.path()).expect_err("the check");
            let Err(opened) = opened(dir.path()) else {
                panic!("the open took {} bytes that are no store", bytes.len());
            };
            assert!(
                matches!(&opened, StoreError::NotAStore(named, _, _) if *named == path),
                "{opened:?}"
            );
            assert_eq!(checked.to_string(), opened.to_string());
            assert!(
                opened.to_string().contains("the daemon makes new ones"),
                "{opened}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    /// The refusal names the program that serves, which is the daemon's word
    /// only when that program is the daemon. Red edit: write "the daemon"
    /// back into `StoreError::NotAStore`'s line.
    #[test]
    fn a_refusal_names_the_program_that_serves() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_FILE);
        private_file::write_private(&path, b"never a store").unwrap();
        let Err(refused) = Store::open(dir.path(), Program::new("echo")) else {
            panic!("a file that is not a store was opened");
        };
        let said = refused.to_string();
        assert!(said.contains("the echo makes new ones"), "{said}");
        assert!(!said.contains("daemon"), "{said}");
    }

    /// Windows: the store is created with the owner-only, no-read-up
    /// descriptor a key file has, and passes the same check.
    #[cfg(windows)]
    #[test]
    fn the_store_is_created_owner_only_and_labelled() {
        let dir = tempfile::tempdir().unwrap();
        drop(opened(dir.path()).unwrap());
        shekyl_win_sec::rendezvous::check_owner_only_labelled(&dir.path().join(STORE_FILE))
            .expect("owner-only and labelled");
        drop(opened(dir.path()).unwrap());
    }

    /// An enrollment is stored as its expanded grants and reads back whole,
    /// across a reopen; the console cell is separate from the enrollments.
    /// Red edit: write the ceiling's bits big-endian, and a reopened
    /// `wallet` ceiling reads as another set.
    #[test]
    fn an_enrollment_survives_a_reopen_as_expanded_grants() {
        let dir = tempfile::tempdir().unwrap();
        let fp = [7u8; 32];
        let enrollment = Enrollment {
            ceiling: Preset::Wallet.grants(),
            enrolled_at: 1_789_000_000,
            by: Enroller::Client([9u8; 32]),
        };
        {
            let store = opened(dir.path()).unwrap();
            written(&store, &fp, enrollment);
            store.commit_console(&[1u8; 32], None).unwrap();
        }
        let store = opened(dir.path()).unwrap();
        assert_eq!(store.get(&fp).unwrap(), Some(enrollment));
        assert_eq!(store.list().unwrap(), vec![(fp, enrollment)]);
        assert_eq!(store.console().unwrap(), Some([1u8; 32]));
        let gone = revoked(&store, &fp);
        assert!(gone.enrollment);
        assert_eq!(gone.sessions, 0);
        let again = revoked(&store, &fp);
        assert!(!again.enrollment);
        assert_eq!(again.sessions, 0);
        assert!(store.list().unwrap().is_empty());
        assert_eq!(store.console().unwrap(), Some([1u8; 32]));
    }

    /// A record of another version is refused, never read as this one.
    #[test]
    fn a_record_of_another_version_is_refused() {
        let mut bytes = Enrollment {
            ceiling: GrantSet::ALL,
            enrolled_at: 0,
            by: Enroller::Host,
        }
        .to_bytes();
        bytes[0] = 2;
        assert!(matches!(
            Enrollment::from_bytes(&bytes),
            Err(StoreError::Corrupt)
        ));
    }
}
