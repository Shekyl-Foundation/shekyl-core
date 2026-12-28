// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The half's wrapping key, from the platform's store (`STAKING_SERVICE.md`
//! STS-Q7, STS-Q18).
//!
//! The install chooses the store once, by the version of systemd it finds,
//! makes the key there and records what it made ([`install`]). The half
//! reads that record and fetches the key ([`fetch_wrapping_key`]); it never
//! works the store out again, so an upgrade of systemd across 250 or 256
//! does not stop it (ruled 2026-12-27). The three stores:
//!
//! - **systemd 256 and later:** a credential scoped to the half's account,
//!   which the half decrypts as that account with
//!   `systemd-creds --user decrypt` ([`WrappingStore::AccountCredential`]).
//! - **250 to 255:** the unit's `LoadCredentialEncrypted=` credential, read
//!   at its fixed path under `/run/credentials/`, never through the service
//!   manager's environment (rule 83) ([`WrappingStore::UnitCredential`]).
//! - **below 250, and where there is no systemd:** a key file in the half's
//!   account ([`WrappingStore::KeyFile`]).
//!
//! The key is never a command-line argument, an environment variable, or a
//! file outside its store: the install hands it to `systemd-creds encrypt`
//! on standard input, and the half takes it from `systemd-creds`' standard
//! output or from the store's file. A store that holds no key, as when a
//! unit's fallback starts with no credential, is [`Fetched::Absent`]; a key
//! the store refuses is [`Fetched::Refused`]. Neither stops the half, which
//! stays up to report it and serves nothing (STS-Q7 point 1).
//!
//! The record, the account's credential and the key file sit in the
//! keystore's directory beside the blocks, under names no block takes.
//! The record is the half's account's own file. Whoever can change it is
//! already in that account, which decrypts the key itself.

use std::io::{self, Read, Write};
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use shekyl_crypto_pq::archival_p::{
    PersonaBlockError, PersonaWrappingKey, PERSONA_WRAPPING_KEY_BYTES,
};
use shekyl_os_account::key_file::{read_key_file, KeyFileError};
use shekyl_os_account::private_file::{create_whole, Access, CreateError};
use zeroize::Zeroizing;

/// The install's record of the store it made.
pub const RECORD_FILE: &str = "wrapping-store";

/// The credential scoped to the half's account (systemd 256 and later).
pub const ACCOUNT_CREDENTIAL_FILE: &str = "wrapping-key.cred";

/// The encrypted credential a unit's `LoadCredentialEncrypted=` names
/// (systemd 250 to 255). It is the superuser's; the half never reads it.
pub const UNIT_CREDENTIAL_FILE: &str = "wrapping-key-unit.cred";

/// The key file, where there is no credential store.
pub const KEY_FILE: &str = "wrapping-key";

/// The name inside each credential, which `systemd-creds` checks when it
/// decrypts, and the file name systemd gives the unit's decrypted copy.
pub const CREDENTIAL_NAME: &str = "wrapping-key";

/// The oldest systemd whose credential can be scoped to an account.
pub const FIRST_ACCOUNT_CREDENTIAL_SYSTEMD: u32 = 256;

/// The oldest systemd with encrypted credentials.
pub const FIRST_UNIT_CREDENTIAL_SYSTEMD: u32 = 250;

/// The record's first line: its format and version.
const RECORD_HEADER: &str = "shekyl-wrapping-store 1";

/// The longest record read. The longest one written is under 400 bytes.
const RECORD_LIMIT: usize = 512;

/// The most of a program's standard error kept for the alarm.
const SAID_LIMIT: usize = 1024;

/// The longest unit name systemd accepts.
const UNIT_NAME_LIMIT: usize = 255;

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
    const fn with_key(self) -> &'static str {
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
    /// `name`, when it is a service unit's name systemd would accept: at
    /// most 255 bytes, ending `.service`, of letters, digits and `:_.@-`,
    /// and not starting with `.` or `-`. A path separator cannot appear, so
    /// the credential's path stays under `/run/credentials/`.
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

/// Where a half's wrapping key is kept, as the install made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrappingStore {
    /// systemd 256 and later: a credential scoped to the half's account, in
    /// the keystore's directory, which the half decrypts as that account.
    AccountCredential {
        /// What the credential is bound to.
        binding: CredentialBinding,
    },
    /// systemd 250 to 255: the unit's `LoadCredentialEncrypted=` credential,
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

/// The store the install recorded in `dir`, or `None` when it recorded
/// none.
///
/// # Errors
///
/// [`RecordError`] when the record cannot be read or is refused.
pub fn read_record(dir: &Path) -> Result<Option<WrappingStore>, RecordError> {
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
    /// `systemd-creds` would not decrypt the credential, saying `said`.
    #[error("systemd-creds did not decrypt the wrapping key ({status}): {said}")]
    Decrypt {
        /// How it exited.
        status: ExitStatus,
        /// What it said, at most [`SAID_LIMIT`] bytes.
        said: String,
    },
    /// `systemd-creds` could not be run.
    #[error("systemd-creds could not be run: {0}")]
    Run(io::Error),
}

/// The programs and the credential root the stores use. Tests stand in
/// their own.
#[derive(Clone, Debug)]
struct Tools {
    systemd_creds: PathBuf,
    systemctl: PathBuf,
    credentials_root: PathBuf,
}

impl Tools {
    fn system() -> Self {
        Self {
            systemd_creds: PathBuf::from("/usr/bin/systemd-creds"),
            systemctl: PathBuf::from("/usr/bin/systemctl"),
            credentials_root: PathBuf::from("/run/credentials"),
        }
    }
}

/// The half's wrapping key, from the store the install recorded in `dir`,
/// the keystore's directory.
#[must_use]
pub fn fetch_wrapping_key(dir: &Path) -> Fetched {
    fetch_with(dir, &Tools::system())
}

fn fetch_with(dir: &Path, tools: &Tools) -> Fetched {
    match read_record(dir) {
        Ok(None) => Fetched::Absent(Absent::Record),
        Err(error) => Fetched::Refused(Refusal::Record(error)),
        Ok(Some(WrappingStore::KeyFile)) => from_file(&dir.join(KEY_FILE)),
        Ok(Some(WrappingStore::UnitCredential { unit, .. })) => from_file(
            &tools
                .credentials_root
                .join(unit.as_str())
                .join(CREDENTIAL_NAME),
        ),
        Ok(Some(WrappingStore::AccountCredential { .. })) => {
            decrypt_account(&dir.join(ACCOUNT_CREDENTIAL_FILE), tools)
        }
    }
}

/// The key in the file at `path`, judged as a key file (owned by this
/// account or the superuser, which a systemd credential is, and reachable
/// by no other).
fn from_file(path: &Path) -> Fetched {
    match read_key_file(path, PERSONA_WRAPPING_KEY_BYTES) {
        Ok(None) => Fetched::Absent(Absent::Key),
        Ok(Some(bytes)) => key_from(&bytes),
        Err(error) => Fetched::Refused(Refusal::File(error)),
    }
}

fn key_from(bytes: &[u8]) -> Fetched {
    match <&[u8; PERSONA_WRAPPING_KEY_BYTES]>::try_from(bytes) {
        Ok(key) => Fetched::Key(PersonaWrappingKey::from_bytes(key)),
        Err(_) => Fetched::Refused(Refusal::Length { found: bytes.len() }),
    }
}

/// Decrypt the account's credential at `credential` as this process's
/// account. The program runs with a cleared environment and its arguments
/// from the record's fixed names; its output is read into one wiped buffer
/// one byte longer than the key, and nothing past it is read.
fn decrypt_account(credential: &Path, tools: &Tools) -> Fetched {
    match std::fs::symlink_metadata(credential) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Fetched::Absent(Absent::Key)
        }
        Err(error) => {
            return Fetched::Refused(Refusal::File(KeyFileError::Io(
                credential.to_path_buf(),
                error,
            )))
        }
        Ok(_) => {}
    }
    let child = Command::new(&tools.systemd_creds)
        .arg("--user")
        .arg("decrypt")
        .arg(format!("--name={CREDENTIAL_NAME}"))
        .arg(credential)
        .arg("-")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => return Fetched::Refused(Refusal::Run(error)),
    };
    let said = said_by(&mut child);
    let mut out = Zeroizing::new([0u8; PERSONA_WRAPPING_KEY_BYTES + 1]);
    let read = child
        .stdout
        .take()
        .map_or(Ok(0), |mut stdout| read_up_to(&mut stdout, &mut out[..]));
    if read.as_ref().is_ok_and(|&n| n > PERSONA_WRAPPING_KEY_BYTES) {
        // More than a key: nothing past it is read.
        drop(child.kill());
    }
    let status = child.wait();
    let said = said.join().unwrap_or_default();
    let (status, read) = match (status, read) {
        (Ok(status), Ok(read)) => (status, read),
        (Err(error), _) | (_, Err(error)) => return Fetched::Refused(Refusal::Run(error)),
    };
    if read <= PERSONA_WRAPPING_KEY_BYTES && !status.success() {
        return Fetched::Refused(Refusal::Decrypt { status, said });
    }
    key_from(&out[..read])
}

/// Read `out.len()` bytes from `from`, or until it ends. The count read.
fn read_up_to(from: &mut impl Read, out: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < out.len() {
        match from.read(&mut out[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// What `child` says on its standard error, read beside its output so a
/// long message cannot stop it: the first [`SAID_LIMIT`] bytes, the rest
/// read and dropped.
fn said_by(child: &mut Child) -> std::thread::JoinHandle<String> {
    let stderr = child.stderr.take();
    std::thread::spawn(move || {
        let Some(mut stderr) = stderr else {
            return String::new();
        };
        let mut kept = Vec::new();
        drop((&mut stderr).take(SAID_LIMIT as u64).read_to_end(&mut kept));
        drop(io::copy(&mut stderr, &mut io::sink()));
        String::from_utf8_lossy(&kept).trim_end().to_owned()
    })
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
        /// What it said, at most [`SAID_LIMIT`] bytes.
        said: String,
    },
    /// A program could not be run, or a file not made.
    #[error("{0}: {1}")]
    Io(PathBuf, io::Error),
    /// The key file or the record could not be created.
    #[error("{0}: {1}")]
    Create(PathBuf, CreateError),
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
/// reads the record.
#[must_use]
pub fn detect_host() -> Host {
    detect_with(&Tools::system())
}

fn detect_with(tools: &Tools) -> Host {
    let version = Command::new(&tools.systemctl)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| systemd_version(&String::from_utf8_lossy(&out.stdout)));
    let tpm = version.is_some()
        && Command::new(&tools.systemd_creds)
            .arg("has-tpm2")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
    Host {
        systemd: version,
        tpm,
    }
}

/// The version `systemctl --version` names on its first line,
/// `systemd 257 (257.13-1~deb13u1)`.
fn systemd_version(said: &str) -> Option<u32> {
    let first = said.lines().next()?;
    let mut words = first.split_ascii_whitespace();
    if words.next()? != "systemd" {
        return None;
    }
    words.next()?.parse().ok()
}

/// Make `store` for the half whose keystore directory is `dir` and whose
/// account is `account`: a new wrapping key in the store, then the record.
/// The install runs as the superuser. A crash before the record is written
/// leaves no record, and the install runs again over what it left.
///
/// # Errors
///
/// [`InstallError`].
pub fn install(
    dir: &Path,
    account: HalfAccount,
    store: &WrappingStore,
) -> Result<(), InstallError> {
    install_with(dir, account, store, &Tools::system())
}

fn install_with(
    dir: &Path,
    account: HalfAccount,
    store: &WrappingStore,
    tools: &Tools,
) -> Result<(), InstallError> {
    let record = dir.join(RECORD_FILE);
    if std::fs::symlink_metadata(&record).is_ok() {
        return Err(InstallError::Recorded(dir.to_path_buf()));
    }
    let key = PersonaWrappingKey::generate().map_err(InstallError::Key)?;
    match store {
        WrappingStore::AccountCredential { binding } => {
            let made = dir.join(ACCOUNT_CREDENTIAL_FILE);
            encrypt(tools, &key, *binding, Some(account.uid), &made)?;
            own(&made, account)?;
        }
        WrappingStore::UnitCredential { binding, .. } => {
            let made = dir.join(UNIT_CREDENTIAL_FILE);
            encrypt(tools, &key, *binding, None, &made)?;
            owner_only(&made)?;
        }
        WrappingStore::KeyFile => {
            let made = dir.join(KEY_FILE);
            let mut bytes = Zeroizing::new(Vec::with_capacity(PERSONA_WRAPPING_KEY_BYTES));
            key.write_to(&mut *bytes)
                .map_err(|error| InstallError::Io(made.clone(), error))?;
            create_afresh(&made, &bytes)?;
            own(&made, account)?;
        }
    }
    create_afresh(&record, store.record().as_bytes())?;
    own(&record, account)
}

/// Encrypt `key` into `made` with `systemd-creds encrypt`, the key on its
/// standard input, under `binding` with no PCR policy, and scoped to `uid`
/// when given.
fn encrypt(
    tools: &Tools,
    key: &PersonaWrappingKey,
    binding: CredentialBinding,
    uid: Option<u32>,
    made: &Path,
) -> Result<(), InstallError> {
    let mut command = Command::new(&tools.systemd_creds);
    command
        .arg("encrypt")
        .arg(format!("--with-key={}", binding.with_key()))
        .arg(format!("--name={CREDENTIAL_NAME}"));
    if binding == CredentialBinding::TpmAndHostKey {
        command.arg("--tpm2-pcrs=");
    }
    if let Some(uid) = uid {
        command.arg(format!("--uid={uid}"));
    }
    let io_error = |error| InstallError::Io(made.to_path_buf(), error);
    let mut child = command
        .arg("-")
        .arg(made)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io_error)?;
    let said = said_by(&mut child);
    let written = child.stdin.take().map_or(Ok(()), |mut stdin| {
        key.write_to(&mut stdin).and_then(|()| stdin.flush())
    });
    let status = child.wait().map_err(io_error)?;
    let said = said.join().unwrap_or_default();
    encrypt_verdict(status, said, written).map_err(|failure| match failure {
        EncryptFailure::Refused { status, said } => InstallError::Encrypt { status, said },
        EncryptFailure::Write(error) => io_error(error),
    })
}

/// Why an encrypt failed.
#[derive(Debug)]
enum EncryptFailure {
    /// `systemd-creds` exited unsuccessfully, saying `said`.
    Refused { status: ExitStatus, said: String },
    /// The key could not be written to a `systemd-creds` that then exited
    /// successfully.
    Write(io::Error),
}

/// The encrypt's outcome. A program that refuses before it reads its input
/// closes the pipe, so the key's write fails too, with a broken pipe or not
/// as the two processes happen to run. The program's own exit and what it
/// said are therefore the answer whenever it failed, and the write is
/// judged only when it succeeded.
fn encrypt_verdict(
    status: ExitStatus,
    said: String,
    written: io::Result<()>,
) -> Result<(), EncryptFailure> {
    if !status.success() {
        return Err(EncryptFailure::Refused { status, said });
    }
    written.map_err(EncryptFailure::Write)
}

/// Create `path` whole with `bytes`, over a file a crash left there before
/// the record was written.
fn create_afresh(path: &Path, bytes: &[u8]) -> Result<(), InstallError> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(InstallError::Io(path.to_path_buf(), error))
        }
        _ => {}
    }
    create_whole(path, bytes, Access::OwnerOnly)
        .map(drop)
        .map_err(|error| InstallError::Create(path.to_path_buf(), error))
}

/// Give `path` to the half's account, readable and writable by it alone.
fn own(path: &Path, account: HalfAccount) -> Result<(), InstallError> {
    chown(path, Some(account.uid), Some(account.gid))
        .map_err(|error| InstallError::Io(path.to_path_buf(), error))?;
    owner_only(path)
}

fn owner_only(path: &Path) -> Result<(), InstallError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| InstallError::Io(path.to_path_buf(), error))
}

#[cfg(test)]
#[path = "wrapping_store_tests.rs"]
mod tests;
