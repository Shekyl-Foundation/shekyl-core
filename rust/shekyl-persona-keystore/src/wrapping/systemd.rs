// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `systemd-creds` and `systemctl` as filters.
//!
//! The key and a credential's ciphertext move on standard input and standard
//! output. This module never gives either program a path: the file is
//! created and read by the store, the same way as the key file. `--name` is
//! what `systemd-creds` checks, which is why the output may be standard
//! output rather than a file whose name would otherwise be embedded
//! (measured on systemd 257, 2026-12-28: `encrypt - -` and `--user decrypt
//! - -` round-trip a wrapping key).

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};

use shekyl_crypto_pq::archival_p::{PersonaWrappingKey, PERSONA_WRAPPING_KEY_BYTES};
use shekyl_locked_pages::Reservation;
use zeroize::Zeroizing;

use super::{
    CredentialBinding, DetectError, Fetched, InstallError, Refusal, CREDENTIAL_NAME,
    FIRST_UNIT_CREDENTIAL_SYSTEMD, UNIT_CREDENTIAL_DIRECTORY,
};

/// Ciphertext `systemd-creds encrypt` wrote for one wrapping key on systemd
/// 257, both `--with-key=host` and `--with-key=host+tpm2 --tpm2-pcrs=`
/// (measured 2026-12-28).
const MEASURED_WRAPPING_CREDENTIAL_BYTES: usize = 584;

/// Envelopes of room over [`MEASURED_WRAPPING_CREDENTIAL_BYTES`]. systemd's
/// own ceiling for any encrypted credential is 1 MiB plus 128 KiB of header
/// (`CREDENTIAL_ENCRYPTED_SIZE_MAX` in `creds-util.h`). [`shekyl_os_account::key_file::read_key_file`]
/// allocates its limit before it reads, so this program does not use that
/// ceiling. A later systemd whose envelope exceeds this product is refused,
/// and the factor is raised from that measurement.
const CREDENTIAL_ENVELOPE_FACTOR: usize = 4;

/// The most ciphertext one wrapping key's credential may be. One byte past
/// it is refused and the rest is not kept.
pub(super) const CREDENTIAL_CIPHERTEXT_LIMIT: usize =
    MEASURED_WRAPPING_CREDENTIAL_BYTES * CREDENTIAL_ENVELOPE_FACTOR;

/// The most of a program's standard error kept for the alarm.
const SAID_LIMIT: usize = 1024;

/// The most of a probe's standard output read: `systemctl --version`'s
/// feature list and `has-tpm2`'s six lines are each under 1 KiB on systemd
/// 257.
const PROBE_LIMIT: usize = 4096;

/// One pipe of output past the limit. A writer that finishes inside it is
/// reaped for its own exit. A writer still going after this much was read
/// is stopped, and the length is why: the default pipe holds this many
/// bytes (16 pages) without the reader.
const PIPE_BUFFER_BYTES: usize = 65_536;

/// The programs the stores use. Tests stand in their own.
#[derive(Clone, Debug)]
pub(super) struct Tools {
    pub(super) systemd_creds: PathBuf,
    pub(super) systemctl: PathBuf,
    pub(super) credentials_root: PathBuf,
    /// systemd's marker that it runs the host (`sd_booted`).
    pub(super) booted: PathBuf,
    /// Where the unit's encrypted credential is kept.
    pub(super) unit_credentials: PathBuf,
}

impl Tools {
    pub(super) fn system() -> Self {
        Self {
            systemd_creds: PathBuf::from("/usr/bin/systemd-creds"),
            systemctl: PathBuf::from("/usr/bin/systemctl"),
            credentials_root: PathBuf::from("/run/credentials"),
            booted: PathBuf::from("/run/systemd/system"),
            unit_credentials: PathBuf::from(UNIT_CREDENTIAL_DIRECTORY),
        }
    }
}

/// What the install finds ([`super::detect_host`]). Only the install asks.
pub(super) fn detect(tools: &Tools) -> Result<super::Host, DetectError> {
    match std::fs::symlink_metadata(&tools.booted) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(super::Host {
                systemd: None,
                tpm: false,
            });
        }
        Err(error) => {
            return Err(DetectError::Booted {
                path: tools.booted.clone(),
                error,
            })
        }
        Ok(_) => {}
    }
    let said = probe(Command::new(&tools.systemctl).arg("--version"))
        .map_err(|why| DetectError::Version { why })?;
    let version = systemd_version(&said).ok_or_else(|| DetectError::Version {
        why: format!("its first line is {:?}", said.lines().next().unwrap_or("")),
    })?;
    if version < FIRST_UNIT_CREDENTIAL_SYSTEMD {
        return Ok(super::Host {
            systemd: Some(version),
            tpm: false,
        });
    }
    // Its exit status is the set of what is missing, so a failure and "no"
    // share it: the first word is the answer.
    let tpm_said = probe_any_exit(Command::new(&tools.systemd_creds).arg("has-tpm2"))
        .map_err(|why| DetectError::Tpm { version, why })?;
    let tpm = match tpm_said.lines().next() {
        Some("yes") => true,
        Some("no" | "partial") => false,
        first => {
            return Err(DetectError::Tpm {
                version,
                why: format!("its first line is {:?}", first.unwrap_or("")),
            })
        }
    };
    Ok(super::Host {
        systemd: Some(version),
        tpm,
    })
}

/// `command`'s standard output when it exits successfully; why not
/// otherwise.
fn probe(command: &mut Command) -> Result<String, String> {
    let (status, out) = run_probe(command)?;
    if status.success() {
        Ok(out)
    } else {
        Err(format!("it exited {status}"))
    }
}

/// `command`'s standard output whatever its exit, when it exited and was
/// not killed; why not otherwise.
fn probe_any_exit(command: &mut Command) -> Result<String, String> {
    let (status, out) = run_probe(command)?;
    if status.code().is_some() {
        Ok(out)
    } else {
        Err(format!("it ended without an exit status ({status})"))
    }
}

/// Run `command` with no environment and no input, keeping at most
/// [`PROBE_LIMIT`] bytes of its standard output. One that writes more is
/// stopped and refused.
fn run_probe(command: &mut Command) -> Result<(ExitStatus, String), String> {
    let mut child = command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("it could not be run: {error}"))?;
    let mut out = vec![0u8; PROBE_LIMIT + 1];
    let read = match child.stdout.take() {
        Some(mut stdout) => read_up_to(&mut stdout, &mut out),
        None => Ok(0),
    };
    let read = match read {
        Ok(read) if read <= PROBE_LIMIT => read,
        Ok(_) => {
            drop(child.kill());
            drop(child.wait());
            return Err(format!("it wrote more than {PROBE_LIMIT} bytes"));
        }
        Err(error) => {
            drop(child.kill());
            drop(child.wait());
            return Err(format!("its output could not be read: {error}"));
        }
    };
    let status = child
        .wait()
        .map_err(|error| format!("it could not be waited for: {error}"))?;
    out.truncate(read);
    let text = String::from_utf8(out).map_err(|_| "it did not write text".to_owned())?;
    Ok((status, text))
}

/// The version `systemctl --version` names on its first line,
/// `systemd 257 (257.13-1~deb13u1)`.
pub(super) fn systemd_version(said: &str) -> Option<u32> {
    let first = said.lines().next()?;
    let mut words = first.split_ascii_whitespace();
    if words.next()? != "systemd" {
        return None;
    }
    words.next()?.parse().ok()
}

/// Encrypt `key` under `binding` with no PCR policy, scoped to `uid` when
/// given. The ciphertext, nothing else.
pub(super) fn encrypt(
    tools: &Tools,
    key: &PersonaWrappingKey,
    binding: CredentialBinding,
    uid: Option<u32>,
) -> Result<Zeroizing<Vec<u8>>, InstallError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(PERSONA_WRAPPING_KEY_BYTES));
    key.write_to(&mut *plain)
        .map_err(|error| InstallError::Io(tools.systemd_creds.clone(), error))?;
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
    command.arg("-").arg("-");
    match filter(&mut command, &plain, CREDENTIAL_CIPHERTEXT_LIMIT) {
        Ok(bytes) if bytes.is_empty() => Err(InstallError::Credential { found: 0 }),
        Ok(bytes) => Ok(bytes),
        Err(FilterFault::TooLong { found }) => Err(InstallError::Credential { found }),
        Err(FilterFault::Failed { status, said }) => Err(InstallError::Encrypt { status, said }),
        Err(FilterFault::Run(error)) => Err(InstallError::Io(tools.systemd_creds.clone(), error)),
    }
}

/// Decrypt the account credential `ciphertext` as this process's account.
/// `ciphertext` was already read through the key-file reader.
pub(super) fn decrypt(tools: &Tools, ciphertext: &[u8], reservation: &mut Reservation) -> Fetched {
    let mut command = Command::new(&tools.systemd_creds);
    command
        .arg("--user")
        .arg("decrypt")
        .arg(format!("--name={CREDENTIAL_NAME}"))
        .arg("-")
        .arg("-");
    match filter(&mut command, ciphertext, PERSONA_WRAPPING_KEY_BYTES) {
        Ok(bytes) => super::key_from(&bytes, reservation),
        Err(FilterFault::TooLong { found }) => Fetched::Refused(Refusal::Length { found }),
        Err(FilterFault::Failed { status, said }) => {
            Fetched::Refused(Refusal::Decrypt { status, said })
        }
        Err(FilterFault::Run(error)) => Fetched::Refused(Refusal::Run(error)),
    }
}

/// Why a filter stopped.
enum FilterFault {
    /// The program exited unsuccessfully.
    Failed { status: ExitStatus, said: String },
    /// It wrote more than its limit. `found` is how many bytes were kept,
    /// one past the limit when the rest was not read.
    TooLong { found: usize },
    /// It could not be run, or its pipes failed, and it had not already
    /// refused.
    Run(io::Error),
}

/// Run `command` with `input` on standard input and at most `limit` bytes,
/// plus one, kept from standard output. A program that refuses is the
/// answer even when writing its input fails, which a program that exits
/// before reading does by breaking the pipe. Output past `limit` is the
/// program's own exit when it finishes within [`PIPE_BUFFER_BYTES`] more,
/// and the length when it is still writing after that, because stopping it
/// is then what ended it.
fn filter(
    command: &mut Command,
    input: &[u8],
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, FilterFault> {
    let mut child = command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(FilterFault::Run)?;
    let said_thread = said_by(&mut child);
    let written = child.stdin.take().map_or(Ok(()), |mut stdin| {
        stdin.write_all(input).and_then(|()| stdin.flush())
    });
    let mut output = Zeroizing::new(vec![0u8; limit + 1]);
    let mut stdout = child.stdout.take();
    let read = match stdout.as_mut() {
        Some(stdout) => read_up_to(stdout, &mut output),
        None => Ok(0),
    };
    let read = match read {
        Ok(read) => read,
        Err(error) => {
            drop(child.kill());
            drop(child.wait());
            drop(said_thread.join());
            return Err(FilterFault::Run(error));
        }
    };
    output.truncate(read);
    let overflow = read > limit;
    if overflow {
        let drained = match stdout.as_mut() {
            Some(stdout) => {
                let mut extra = vec![0u8; PIPE_BUFFER_BYTES];
                read_up_to(stdout, &mut extra).unwrap_or(0)
            }
            None => 0,
        };
        drop(stdout);
        if drained == PIPE_BUFFER_BYTES {
            drop(child.kill());
            drop(child.wait());
            drop(said_thread.join());
            return Err(FilterFault::TooLong { found: read });
        }
        let status = match child.wait() {
            Ok(status) => status,
            Err(error) => {
                drop(said_thread.join());
                return Err(FilterFault::Run(error));
            }
        };
        let said = said_thread.join().unwrap_or_default();
        return Err(if status.success() {
            FilterFault::TooLong { found: read }
        } else {
            FilterFault::Failed { status, said }
        });
    }
    drop(stdout);
    let status = match child.wait() {
        Ok(status) => status,
        Err(error) => {
            drop(said_thread.join());
            return Err(FilterFault::Run(error));
        }
    };
    let said = said_thread.join().unwrap_or_default();
    match encrypt_verdict(status, said, written) {
        Ok(()) => Ok(output),
        Err(EncryptFailure::Refused { status, said }) => Err(FilterFault::Failed { status, said }),
        Err(EncryptFailure::Write(error)) => Err(FilterFault::Run(error)),
    }
}

/// Why an encrypt failed, as the program's exit or as the write of its
/// input. The program's exit wins when both happen.
#[derive(Debug)]
pub(super) enum EncryptFailure {
    /// `systemd-creds` exited unsuccessfully, saying `said`.
    Refused {
        /// How it exited.
        status: ExitStatus,
        /// What it said, at most [`SAID_LIMIT`] bytes.
        said: String,
    },
    /// The input could not be written to a program that then exited
    /// successfully.
    Write(io::Error),
}

/// The program's outcome against the write of its input. A program that
/// refuses before it reads closes the pipe, so the write fails too, with a
/// broken pipe or not as the two processes happen to run. The program's own
/// exit and what it said are the answer whenever it failed, and the write
/// is judged only when it succeeded.
pub(super) fn encrypt_verdict(
    status: ExitStatus,
    said: String,
    written: io::Result<()>,
) -> Result<(), EncryptFailure> {
    if !status.success() {
        return Err(EncryptFailure::Refused { status, said });
    }
    written.map_err(EncryptFailure::Write)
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
