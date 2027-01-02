// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The half's wrapping key, from the platform's store (`STAKING_SERVICE.md`
//! STS-Q7, STS-Q18).
//!
//! The install chooses the store once, by the version of systemd it finds,
//! makes the key there and records what it made ([`install`]). The half
//! opens its [`BlockStore`] and reads that record ([`BlockStore::wrapping_store`]);
//! it never works the store out again, so an upgrade of systemd across 251
//! or 256 does not stop it (ruled 2026-12-27). The three stores:
//!
//! - **systemd 256 and later:** a credential scoped to the half's account.
//!   `systemd-creds` encrypts and decrypts on standard input and standard
//!   output ([`systemd`]). This module writes and reads the file.
//! - **251 to 255:** the unit's `LoadCredentialEncrypted=` credential, in
//!   systemd's encrypted credential directory under a name of the half's
//!   unit ([`unit_credential_file`]). The install writes it the same way.
//!   The half reads systemd's decrypted copy at
//!   `/run/credentials/<unit>/wrapping-key`, never through the service
//!   manager's environment (rule 83).
//! - **below 251, and where there is no systemd:** a key file. systemd 250
//!   has encrypted credentials but no `systemd-creds has-tpm2`, which the
//!   install needs to choose the binding (ruled 2026-12-28).
//!
//! Every file is created whole, owned before its name exists, and read
//! through the key-file reader. The install holds the directory from the
//! moment it looks for a record until that record is the half's, so a
//! second install finds the record and does not replace the key. A store
//! that holds no key is [`Fetched::Absent`]; a key the store refuses is
//! [`Fetched::Refused`]. Neither stops the half (STS-Q7 point 1).
//!
//! The record, the account's credential and the key file sit in the
//! keystore's directory beside the blocks, under names no block takes. The
//! unit's credential is the superuser's and sits in systemd's directory.
//!
//! The install asks the host only what it can answer: a probe that fails
//! is a refusal naming that probe, never "no systemd" or "no TPM"
//! ([`detect_host`]).

use std::fs::File;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use shekyl_crypto_pq::archival_p::{
    PersonaBlockError, PersonaWrappingKey, PERSONA_WRAPPING_KEY_BYTES,
};
use shekyl_locked_pages::Reservation;
use shekyl_os_account::key_file::{read_key_file, KeyFileError};
use shekyl_os_account::private_file::{
    staged_file, Access, Create, CreateError, Owner, StagedWrite,
};
use zeroize::Zeroizing;

use crate::block_store::{judge_directory_as, BlockStore};

mod systemd;

use systemd::Tools;

/// The install's record of the store it made.
pub const RECORD_FILE: &str = "wrapping-store";

/// The credential scoped to the half's account (systemd 256 and later).
pub const ACCOUNT_CREDENTIAL_FILE: &str = "wrapping-key.cred";

/// systemd's directory of encrypted credentials, where a unit's
/// `LoadCredentialEncrypted=` credential is kept (systemd 251 to 255). The
/// install makes it, the superuser's alone, when it is absent.
pub const UNIT_CREDENTIAL_DIRECTORY: &str = "/etc/credstore.encrypted";

/// The encrypted credential the half's unit loads (systemd 251 to 255),
/// named for the unit so two halves on one host do not share a file. The
/// unit names this path in full: `LoadCredentialEncrypted=wrapping-key:`
/// and the path. It is the superuser's; the half never reads it.
#[must_use]
pub fn unit_credential_file(unit: &UnitName) -> PathBuf {
    Path::new(UNIT_CREDENTIAL_DIRECTORY).join(unit_credential_name(unit))
}

fn unit_credential_name(unit: &UnitName) -> String {
    format!("{}.{CREDENTIAL_NAME}", unit.as_str())
}

/// The key file, where there is no credential store.
pub const KEY_FILE: &str = "wrapping-key";

/// The name inside each credential, which `systemd-creds` checks when it
/// decrypts, and the file name systemd gives the unit's decrypted copy.
pub const CREDENTIAL_NAME: &str = "wrapping-key";

/// The oldest systemd whose credential can be scoped to an account.
pub const FIRST_ACCOUNT_CREDENTIAL_SYSTEMD: u32 = 256;

/// The oldest systemd whose unit credential the install makes. 250 added
/// encrypted credentials; 251 added `systemd-creds has-tpm2`, which the
/// install needs to choose the binding (ruled 2026-12-28).
pub const FIRST_UNIT_CREDENTIAL_SYSTEMD: u32 = 251;

/// The record's first line: its format and version.
const RECORD_HEADER: &str = "shekyl-wrapping-store 1";

/// The longest record read. The longest one written is under 400 bytes.
const RECORD_LIMIT: usize = 512;

/// What a credential is bound to (STS-Q7 point 2): the TPM and the host key
/// with no PCR policy, or the host key alone where there is no TPM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialBinding {
    /// The TPM and the host key, no PCR.
    TpmAndHostKey,
    /// The host key alone.
    HostKey,
}

impl CredentialBinding {
    /// The binding for a host with or without a TPM.
    #[must_use]
    pub const fn for_host(tpm: bool) -> Self {
        if tpm {
            Self::TpmAndHostKey
        } else {
            Self::HostKey
        }
    }

    /// `systemd-creds encrypt`'s `--with-key=`.
    pub(super) const fn with_key(self) -> &'static str {
        match self {
            Self::TpmAndHostKey => "host+tpm2",
            Self::HostKey => "host",
        }
    }

    /// The record's word.
    const fn word(self) -> &'static str {
        match self {
            Self::TpmAndHostKey => "tpm-and-host-key",
            Self::HostKey => "host-key",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        match word {
            "tpm-and-host-key" => Some(Self::TpmAndHostKey),
            "host-key" => Some(Self::HostKey),
            _ => None,
        }
    }
}

/// A systemd service unit's name, checked: the half's unit, whose
/// credential directory is `/run/credentials/<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitName(String);

impl UnitName {
    /// `name`, when it is a service unit's name systemd would accept, short
    /// enough that its unit credential's file can be named: at most
    /// [`UNIT_NAME_LIMIT`] bytes, ending `.service`, of letters, digits and
    /// `:_.@-`, and not starting with `.` or `-`. A path separator cannot
    /// appear, so the credential's path stays under `/run/credentials/`.
    pub fn new(name: &str) -> Result<Self, RecordError> {
        let stem = name.strip_suffix(".service").unwrap_or("");
        let well_formed = name.len() <= UNIT_NAME_LIMIT
            && !stem.is_empty()
            && !stem.starts_with(['.', '-'])
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_.@-".contains(&b));
        if well_formed {
            Ok(Self(name.to_owned()))
        } else {
            Err(RecordError::Unit(name.to_owned()))
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The longest unit name the keystore takes: systemd's 255 bytes, less
/// what the unit credential's file name adds to it while it is written
/// (`.wrapping-key`, then the staged `.creating`), so that name stays
/// within a file name's 255 bytes.
const UNIT_NAME_LIMIT: usize = FILE_NAME_LIMIT
    - 1
    - CREDENTIAL_NAME.len()
    - shekyl_os_account::private_file::CREATING_SUFFIX.len();

/// The longest file name Linux takes, in bytes (`NAME_MAX`).
const FILE_NAME_LIMIT: usize = 255;

/// Where a half's wrapping key is kept, as the install made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrappingStore {
    /// systemd 256 and later: a credential scoped to the half's account, in
    /// the keystore's directory, which the half decrypts as that account.
    AccountCredential {
        /// What the credential is bound to.
        binding: CredentialBinding,
    },
    /// systemd 251 to 255: the unit's `LoadCredentialEncrypted=` credential,
    /// which systemd decrypts at the unit's start into
    /// `/run/credentials/<unit>/wrapping-key`.
    UnitCredential {
        /// The half's unit.
        unit: UnitName,
        /// What the credential is bound to.
        binding: CredentialBinding,
    },
    /// A key file in the keystore's directory, the half's account's own.
    KeyFile,
}

impl WrappingStore {
    /// The store the install makes for a host: `systemd` is the version it
    /// found, `None` where there is no systemd, and `tpm` whether the host
    /// has a TPM systemd can use. `unit` is the half's unit, used below 256.
    #[must_use]
    pub fn choose(systemd: Option<u32>, tpm: bool, unit: UnitName) -> Self {
        let binding = CredentialBinding::for_host(tpm);
        match systemd {
            Some(version) if version >= FIRST_ACCOUNT_CREDENTIAL_SYSTEMD => {
                Self::AccountCredential { binding }
            }
            Some(version) if version >= FIRST_UNIT_CREDENTIAL_SYSTEMD => {
                Self::UnitCredential { unit, binding }
            }
            _ => Self::KeyFile,
        }
    }

    /// What the half's status read names (STS-Q7 point 1).
    #[must_use]
    pub fn binding_shown(&self) -> &'static str {
        match self {
            Self::AccountCredential { binding } | Self::UnitCredential { binding, .. } => {
                match binding {
                    CredentialBinding::TpmAndHostKey => {
                        "a credential bound to the TPM and the host key"
                    }
                    CredentialBinding::HostKey => "a credential bound to the host key",
                }
            }
            Self::KeyFile => "a key file",
        }
    }

    /// The file the install writes for this store: in the keystore's
    /// directory `dir`, or for the unit's credential in systemd's.
    fn file(&self, dir: &Path, tools: &Tools) -> PathBuf {
        match self {
            Self::AccountCredential { .. } => dir.join(ACCOUNT_CREDENTIAL_FILE),
            Self::UnitCredential { unit, .. } => {
                tools.unit_credentials.join(unit_credential_name(unit))
            }
            Self::KeyFile => dir.join(KEY_FILE),
        }
    }

    /// Who owns that file. The unit credential is the superuser's: systemd
    /// reads it when the unit starts, and the half reads the decrypted copy,
    /// not this file. `None` leaves it with the installing account.
    fn owned_by(&self, account: HalfAccount) -> Option<HalfAccount> {
        match self {
            Self::UnitCredential { .. } => None,
            Self::AccountCredential { .. } | Self::KeyFile => Some(account),
        }
    }

    /// The record's text.
    fn record(&self) -> String {
        match self {
            Self::AccountCredential { binding } => format!(
                "{RECORD_HEADER}\nstore account-credential\nbinding {}\n",
                binding.word()
            ),
            Self::UnitCredential { unit, binding } => format!(
                "{RECORD_HEADER}\nstore unit-credential\nunit {}\nbinding {}\n",
                unit.as_str(),
                binding.word()
            ),
            Self::KeyFile => format!("{RECORD_HEADER}\nstore key-file\n"),
        }
    }

    /// The store a record names. Every line is the one its place expects,
    /// and the record ends with its last line's newline; anything else is
    /// refused by what was wrong, never read as a default.
    fn from_record(text: &str) -> Result<Self, RecordError> {
        let body = text
            .strip_suffix('\n')
            .ok_or(RecordError::Malformed("it does not end with a newline"))?;
        let mut lines = body.split('\n');
        if lines.next() != Some(RECORD_HEADER) {
            return Err(RecordError::Malformed(
                "its first line is not this format's",
            ));
        }
        let mut field = |key: &'static str| -> Result<&str, RecordError> {
            lines
                .next()
                .and_then(|line| line.strip_prefix(key))
                .and_then(|rest| rest.strip_prefix(' '))
                .ok_or(RecordError::Missing(key))
        };
        let store = match field("store")? {
            "account-credential" => Self::AccountCredential {
                binding: binding_of(field("binding")?)?,
            },
            "unit-credential" => {
                let unit = UnitName::new(field("unit")?)?;
                Self::UnitCredential {
                    unit,
                    binding: binding_of(field("binding")?)?,
                }
            }
            "key-file" => Self::KeyFile,
            other => return Err(RecordError::Store(other.to_owned())),
        };
        match lines.next() {
            None => Ok(store),
            Some(_) => Err(RecordError::Malformed("it has a line after its last field")),
        }
    }
}

fn binding_of(word: &str) -> Result<CredentialBinding, RecordError> {
    CredentialBinding::from_word(word).ok_or_else(|| RecordError::Binding(word.to_owned()))
}

/// Why the record was refused.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// It could not be read, or another account can reach it.
    #[error("the wrapping-key record: {0}")]
    File(KeyFileError),
    /// It is longer than any record written.
    #[error("the wrapping-key record is longer than {RECORD_LIMIT} bytes")]
    TooLong,
    /// It is not text.
    #[error("the wrapping-key record is not text")]
    NotText,
    /// Its shape is wrong.
    #[error("the wrapping-key record is refused: {0}")]
    Malformed(&'static str),
    /// A field is missing or out of its place.
    #[error("the wrapping-key record has no `{0}` line where it belongs")]
    Missing(&'static str),
    /// It names a store this program does not have.
    #[error("the wrapping-key record names a store this program does not know: {0:?}")]
    Store(String),
    /// It names a binding this program does not have.
    #[error("the wrapping-key record names a binding this program does not know: {0:?}")]
    Binding(String),
    /// It names a unit systemd would not accept.
    #[error("{0:?} is not a service unit's name")]
    Unit(String),
}

/// The store recorded in `dir`, or `None` when nothing is recorded.
fn read_record(dir: &Path) -> Result<Option<WrappingStore>, RecordError> {
    let Some(bytes) =
        read_key_file(&dir.join(RECORD_FILE), RECORD_LIMIT).map_err(RecordError::File)?
    else {
        return Ok(None);
    };
    if bytes.len() > RECORD_LIMIT {
        return Err(RecordError::TooLong);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| RecordError::NotText)?;
    WrappingStore::from_record(text).map(Some)
}

impl BlockStore {
    /// The store the install recorded here, or `None` when it recorded none.
    ///
    /// # Errors
    ///
    /// [`RecordError`] when the record cannot be read or is refused.
    pub fn wrapping_store(&self) -> Result<Option<WrappingStore>, RecordError> {
        read_record(self.directory())
    }

    /// The half's wrapping key, from the store the install recorded here,
    /// into a slot of the locked arena drawn from `reservation`
    /// (`PersonaWrappingKey::NEED`).
    #[must_use]
    pub fn wrapping_key(&self, reservation: &mut Reservation) -> Fetched {
        self.wrapping_key_with(&Tools::system(), reservation)
    }

    fn wrapping_key_with(&self, tools: &Tools, reservation: &mut Reservation) -> Fetched {
        fetch(self, tools, reservation)
    }
}

/// What the store gave.
#[derive(Debug)]
pub enum Fetched {
    /// The key.
    Key(PersonaWrappingKey),
    /// No key to fetch.
    Absent(Absent),
    /// The store's key was refused.
    Refused(Refusal),
}

/// What is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Absent {
    /// The install recorded no store: this half was never installed.
    Record,
    /// The recorded store holds no key: the unit started with no credential,
    /// as its fallback does, or the credential or key file is gone.
    Key,
}

/// Why the store's key was refused.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The record was refused.
    #[error(transparent)]
    Record(RecordError),
    /// The credential or key file could not be read, or another account can
    /// reach it.
    #[error("the wrapping key: {0}")]
    File(KeyFileError),
    /// The store gave the wrong number of bytes. `found` past the key's
    /// length means at least that many.
    #[error("the wrapping key is {found} bytes, not {PERSONA_WRAPPING_KEY_BYTES}")]
    Length {
        /// How many bytes the store gave.
        found: usize,
    },
    /// The credential is not one wrapping key's. `found` past
    /// [`systemd::CREDENTIAL_CIPHERTEXT_LIMIT`] means at least that many,
    /// and the rest was not read.
    #[error(
        "the wrapping credential is {found} bytes; this program reads at most {}",
        systemd::CREDENTIAL_CIPHERTEXT_LIMIT
    )]
    Credential {
        /// How many bytes were read.
        found: usize,
    },
    /// `systemd-creds` would not decrypt the credential, saying `said`.
    #[error("systemd-creds did not decrypt the wrapping key ({status}): {said}")]
    Decrypt {
        /// How it exited.
        status: ExitStatus,
        /// What it said.
        said: String,
    },
    /// `systemd-creds` could not be run.
    #[error("systemd-creds could not be run: {0}")]
    Run(io::Error),
}

fn fetch(store: &BlockStore, tools: &Tools, reservation: &mut Reservation) -> Fetched {
    let dir = store.directory();
    match read_record(dir) {
        Ok(None) => Fetched::Absent(Absent::Record),
        Err(error) => Fetched::Refused(Refusal::Record(error)),
        Ok(Some(WrappingStore::KeyFile)) => from_file(&dir.join(KEY_FILE), reservation),
        Ok(Some(WrappingStore::UnitCredential { unit, .. })) => from_file(
            &tools
                .credentials_root
                .join(unit.as_str())
                .join(CREDENTIAL_NAME),
            reservation,
        ),
        Ok(Some(WrappingStore::AccountCredential { .. })) => {
            from_account_credential(&dir.join(ACCOUNT_CREDENTIAL_FILE), tools, reservation)
        }
    }
}

/// The key in the file at `path`, judged as a key file.
fn from_file(path: &Path, reservation: &mut Reservation) -> Fetched {
    match read_key_file(path, PERSONA_WRAPPING_KEY_BYTES) {
        Ok(None) => Fetched::Absent(Absent::Key),
        Ok(Some(bytes)) => key_from(&bytes, reservation),
        Err(error) => Fetched::Refused(Refusal::File(error)),
    }
}

/// The account credential at `path`: the key-file reader, then
/// `systemd-creds` over the bytes it returned. A symlink, a wide mode and
/// a file past the credential limit never reach the program.
fn from_account_credential(path: &Path, tools: &Tools, reservation: &mut Reservation) -> Fetched {
    let ciphertext = match read_key_file(path, systemd::CREDENTIAL_CIPHERTEXT_LIMIT) {
        Ok(None) => return Fetched::Absent(Absent::Key),
        Ok(Some(bytes)) if bytes.len() > systemd::CREDENTIAL_CIPHERTEXT_LIMIT => {
            return Fetched::Refused(Refusal::Credential { found: bytes.len() });
        }
        Ok(Some(bytes)) => bytes,
        Err(error) => return Fetched::Refused(Refusal::File(error)),
    };
    systemd::decrypt(tools, &ciphertext, reservation)
}

pub(super) fn key_from(bytes: &[u8], reservation: &mut Reservation) -> Fetched {
    match <&[u8; PERSONA_WRAPPING_KEY_BYTES]>::try_from(bytes) {
        Ok(key) => Fetched::Key(PersonaWrappingKey::from_bytes_in(reservation, key)),
        Err(_) => Fetched::Refused(Refusal::Length { found: bytes.len() }),
    }
}

/// The half's account, which owns what the install makes for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HalfAccount {
    /// Its user id.
    pub uid: u32,
    /// Its group id.
    pub gid: u32,
}

/// Why the install could not make the store.
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    /// The directory is not one only this account can enter.
    #[error("the keystore directory {}: {why}", dir.display())]
    Directory {
        /// The directory.
        dir: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// A store is already recorded. Moving a half to another binding is a
    /// step of its own, which wraps every block again (ruled 2026-12-27).
    #[error("a wrapping-key store is already recorded in {0}; it is not replaced")]
    Recorded(PathBuf),
    /// No key could be made.
    #[error("the wrapping key could not be made: {0}")]
    Key(PersonaBlockError),
    /// `systemd-creds encrypt` failed, saying `said`.
    #[error("systemd-creds did not encrypt the wrapping key ({status}): {said}")]
    Encrypt {
        /// How it exited.
        status: ExitStatus,
        /// What it said.
        said: String,
    },
    /// The ciphertext is not one wrapping key's credential.
    #[error(
        "the wrapping credential is {found} bytes; this program reads at most {}",
        systemd::CREDENTIAL_CIPHERTEXT_LIMIT
    )]
    Credential {
        /// How many bytes `systemd-creds` wrote.
        found: usize,
    },
    /// A program could not be run, or a file not made.
    #[error("{0}: {1}")]
    Io(PathBuf, io::Error),
    /// The key file or the record could not be created.
    #[error("{0}: {1}")]
    Create(PathBuf, CreateError),
}

/// Why the install could not read the host. Each names the probe that
/// failed; none is read as "no systemd" or "no TPM".
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    /// Whether systemd runs this host could not be read: its marker
    /// directory, `/run/systemd/system`, gave `error`.
    #[error("whether systemd runs this host ({}): {error}", path.display())]
    Booted {
        /// The marker.
        path: PathBuf,
        /// What reading it gave.
        error: io::Error,
    },
    /// systemd runs this host, and `systemctl --version` did not name its
    /// version: `why`.
    #[error("systemd runs this host, but `systemctl --version` did not name its version: {why}")]
    Version {
        /// What it did instead.
        why: String,
    },
    /// `systemd-creds has-tpm2` did not answer yes, no or partial: `why`.
    #[error(
        "`systemd-creds has-tpm2` (systemd {version}) did not say whether there is a TPM: {why}"
    )]
    Tpm {
        /// systemd's version.
        version: u32,
        /// What it did instead.
        why: String,
    },
}

/// What the install found on this host: the version of systemd, `None`
/// where there is none, and whether systemd has a TPM to bind to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    /// systemd's version.
    pub systemd: Option<u32>,
    /// Whether systemd can use a TPM here.
    pub tpm: bool,
}

/// What the install finds on this host. Only the install asks; the half
/// reads the record. There is no systemd when its marker directory,
/// `/run/systemd/system`, is absent. Where there is, its version is
/// `systemctl --version`'s, and from 251 on the TPM is `systemd-creds
/// has-tpm2`'s first word: `yes`, or `no` or `partial` for none systemd can
/// use.
///
/// # Errors
///
/// [`DetectError`], naming the probe that failed.
pub fn detect_host() -> Result<Host, DetectError> {
    systemd::detect(&systemd::Tools::system())
}

/// Make `store` for the half whose keystore directory is `dir` and whose
/// account is `account`: a new wrapping key in the store, then the record.
/// The install runs as the superuser, and judges `dir` as `account`'s,
/// the account that opens it: only that account may enter it. It holds
/// `dir` until the record's name exists, and that inode is already the half's, so a crash leaves
/// either no record or a record the half can read. A second install finds
/// the record and does not replace the key.
///
/// The key is made in a slot of the locked arena drawn from `reservation`
/// (`PersonaWrappingKey::NEED`).
///
/// # Errors
///
/// [`InstallError`].
pub fn install(
    dir: &Path,
    account: HalfAccount,
    store: &WrappingStore,
    reservation: &mut Reservation,
) -> Result<(), InstallError> {
    install_with(dir, account, store, &systemd::Tools::system(), reservation)
}

fn install_with(
    dir: &Path,
    account: HalfAccount,
    store: &WrappingStore,
    tools: &Tools,
    reservation: &mut Reservation,
) -> Result<(), InstallError> {
    let _held = lock_directory(dir)?;
    judge_directory_as(dir, account.uid).map_err(|why| InstallError::Directory {
        dir: dir.to_path_buf(),
        why,
    })?;
    let record = dir.join(RECORD_FILE);
    if std::fs::symlink_metadata(&record).is_ok() {
        return Err(InstallError::Recorded(dir.to_path_buf()));
    }
    let key = PersonaWrappingKey::generate_in(reservation).map_err(InstallError::Key)?;
    let material = store.file(dir, tools);
    if let WrappingStore::UnitCredential { .. } = store {
        unit_credential_directory(&tools.unit_credentials)?;
    }
    clear_unrecorded(&material)?;
    let bytes = match store {
        WrappingStore::KeyFile => {
            let mut plain = Zeroizing::new(Vec::with_capacity(PERSONA_WRAPPING_KEY_BYTES));
            key.write_to(&mut *plain)
                .map_err(|error| InstallError::Io(material.clone(), error))?;
            plain
        }
        WrappingStore::AccountCredential { binding } => {
            systemd::encrypt(tools, &key, *binding, Some(account.uid))?
        }
        WrappingStore::UnitCredential { binding, .. } => {
            systemd::encrypt(tools, &key, *binding, None)?
        }
    };
    publish(&material, &bytes, store.owned_by(account))?;
    match publish(&record, store.record().as_bytes(), Some(account)) {
        Err(InstallError::Create(_, CreateError::Exists(_))) => {
            Err(InstallError::Recorded(dir.to_path_buf()))
        }
        other => other,
    }
}

/// The directory, held exclusively until this value drops. The lock is the
/// directory's own inode (`flock`), so the install adds no lock file. A
/// process that stops releases it, and the next install retries over
/// whatever the record does not yet name.
struct DirectoryLock {
    _file: File,
}

fn lock_directory(dir: &Path) -> Result<DirectoryLock, InstallError> {
    let file = File::open(dir).map_err(|error| InstallError::Io(dir.to_path_buf(), error))?;
    file.lock()
        .map_err(|error| InstallError::Io(dir.to_path_buf(), error))?;
    Ok(DirectoryLock { _file: file })
}

/// systemd's encrypted credential directory, made the superuser's alone
/// when it is absent, as systemd's own `tmpfiles.d/credstore.conf` makes
/// it. One that is there is judged as this account's: only it may enter.
fn unit_credential_directory(path: &Path) -> Result<(), InstallError> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(InstallError::Io(path.to_path_buf(), error)),
    }
    judge_directory_as(path, shekyl_os_account::effective_uid()).map_err(|why| {
        InstallError::Directory {
            dir: path.to_path_buf(),
            why,
        }
    })
}

/// Remove a key file a crash left before the record existed. The record
/// itself is never removed: its creation refuses when the name exists.
fn clear_unrecorded(path: &Path) -> Result<(), InstallError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(InstallError::Io(path.to_path_buf(), error)),
    }
}

/// Create `path` whole with `bytes`, mode `0600`. When `owner` is set,
/// the staged file is that account's from its creating handle, and the
/// owner and mode are synced with the bytes before the name `path` exists:
/// the published file is never a root-owned record the next install would
/// refuse to touch, and nothing names the staged file by its path to
/// change it, in a directory the half's account may write.
fn publish(path: &Path, bytes: &[u8], owner: Option<HalfAccount>) -> Result<(), InstallError> {
    publish_staged(path, bytes, owner, |_| {})
}

/// [`publish`], with `staged` run on the staged file's path between its
/// creation and its commit: what another process in the directory could do
/// there. Only the tests pass anything but nothing.
fn publish_staged(
    path: &Path,
    bytes: &[u8],
    owner: Option<HalfAccount>,
    staged: impl FnOnce(&Path),
) -> Result<(), InstallError> {
    let created = match owner {
        Some(account) => StagedWrite::<Create>::create_owned(
            path,
            bytes,
            Access::OwnerOnly,
            Owner {
                uid: account.uid,
                gid: account.gid,
            },
        ),
        None => StagedWrite::<Create>::create(path, bytes, Access::OwnerOnly),
    }
    .map_err(|error| InstallError::Create(path.to_path_buf(), error.into()))?;
    staged(&staged_file::<Create>(path));
    created
        .commit()
        .map(drop)
        .map_err(|error| InstallError::Create(path.to_path_buf(), error))
}

#[cfg(test)]
mod tests;
