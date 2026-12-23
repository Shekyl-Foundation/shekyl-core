// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A Windows server's pipe and the record that names it: published by the
//! server, read and dialled by its clients (`docs/design/RPC_CHANNEL.md`
//! §7.1; `docs/design/STAKING_WALLET_RESTART.md` §2.3).
//!
//! A pipe has no containing directory, so the containment a Unix socket
//! gets from its owner-only directory is rebuilt here, the same way for
//! every server that publishes one (a run-as-me daemon's owner's leg, a
//! wallet server on its account's pipe):
//!
//! - **The pipe's name is drawn at random on each start**, in its kind's
//!   namespace, and created with `first_pipe_instance`: nobody can have
//!   taken a name that did not exist a moment ago, so a pipe another
//!   account made under a guessed name has no effect (RT-P8 item 2).
//! - **The record** is a labelled, owner-only file in the account's
//!   rendezvous directory, named by RT-O10 for the network. It is published
//!   after the pipe exists, atomically (staged beside the path and renamed
//!   over it), so a reader sees the old record or the new one.
//! - **The start-up dial.** Before publishing, an existing record is read
//!   and its pipe dialled through the peer check: it answers, so another
//!   server of this account and kind is running for the network, and this
//!   one refuses; nothing listens, so the record is stale and replaced; the
//!   check refuses the pipe, so it is reported and left. A pipe of another
//!   logon session refuses this one's open, which is that session's server
//!   running.
//! - **Clean exit** removes the record before the pipe closes, so the name
//!   is never free while a record still points at it, and removes only the
//!   record this server wrote.
//!
//! A client reads the record of the kind it expects ([`Record::parse`]),
//! refuses another logon session's from the record without dialling, and
//! opens the pipe through `shekyl_win_sec::open_verified`, which checks the
//! pipe's owner and integrity before a byte is written.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rand_core::{OsRng, RngCore};
use shekyl_os_account::private_file::{Access, CommitError, Durability, Replace, StagedWrite};
use shekyl_rpc_rendezvous::{Record, RecordKind};
use shekyl_win_sec::rendezvous::{ensure_data_home, ensure_rendezvous_dir};
use shekyl_win_sec::{
    current_logon_sid, open_verified, open_verified_by, DialError, OwnerOnlyPipeListener,
    VerifiedPipe,
};

/// Bytes drawn for a pipe's name: 32 hex characters after its prefix.
const PIPE_NAME_DRAW: usize = 16;

/// Where a server publishes its record.
#[derive(Clone, Copy, Debug)]
pub struct PipePlan<'a> {
    /// Which server the record names.
    pub kind: RecordKind,
    /// The record's path.
    pub path: &'a Path,
    /// The rendezvous directory it is in, created or checked.
    pub dir: &'a Path,
    /// The account's data home, created or checked first when given.
    pub data_home: Option<&'a Path>,
}

/// Why a server could not publish its pipe.
#[derive(Debug)]
pub enum PublishRefusal {
    /// Another server of this account and kind answers at the recorded pipe,
    /// or holds it from another logon session.
    Running,
    /// The record, or the pipe it names, is not this account's: what was
    /// found.
    Impostor(String),
    /// A directory failed its check, or a create failed: what was found.
    Unusable(String),
    /// The record could not be replaced.
    Commit(CommitError),
}

/// A server's pipe, created, with its record published: not yet served.
///
/// The record is declared first, so dropping the whole removes the record
/// before the pipe closes.
pub struct PublishedPipe {
    /// The record. Dropping it removes the record if it is still this
    /// server's; drop it before the listener, so the name is never free
    /// while a record points at it.
    pub rendezvous: PipeRendezvous,
    /// The pipe to serve.
    pub listener: OwnerOnlyPipeListener,
    /// How far the record's write is known to be on disk.
    pub durability: Durability,
}

/// The published record. Dropping it removes the record if it is still the
/// one this server wrote.
#[derive(Debug)]
pub struct PipeRendezvous(PipePlace);

/// Where a record is and what it says: what a watch compares.
#[derive(Clone, Debug)]
pub struct PipePlace {
    path: PathBuf,
    dir: PathBuf,
    record: Vec<u8>,
}

/// Prepare the directories, dial any existing record, create the pipe and
/// publish its record. Called inside the server's runtime: the pipe
/// registers with it.
///
/// # Errors
///
/// [`PublishRefusal`].
pub fn publish(plan: &PipePlan<'_>) -> Result<PublishedPipe, PublishRefusal> {
    if let Some(home) = plan.data_home {
        ensure_data_home(home).map_err(|e| {
            PublishRefusal::Unusable(format!("the data home {} {e}", home.display()))
        })?;
    }
    ensure_rendezvous_dir(plan.dir).map_err(|e| PublishRefusal::Unusable(e.to_string()))?;
    let session = current_logon_sid().map_err(|e| {
        PublishRefusal::Unusable(format!("this logon session cannot be identified: {e}"))
    })?;
    dial_existing(plan, session.as_str())?;
    let mut draw = [0u8; PIPE_NAME_DRAW];
    OsRng.fill_bytes(&mut draw);
    let pipe = format!(
        "{}{}",
        plan.kind.pipe_prefix(),
        draw.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let listener = OwnerOnlyPipeListener::bind(pipe.clone())
        .map_err(|e| PublishRefusal::Unusable(format!("the pipe cannot be created: {e}")))?;
    let record = Record {
        kind: plan.kind,
        pipe,
        session: session.as_str().to_owned(),
    }
    .bytes();
    let durability = StagedWrite::<Replace>::create(plan.path, &record, Access::OwnerOnly)
        .and_then(StagedWrite::<Replace>::commit)
        .map_err(PublishRefusal::Commit)?;
    Ok(PublishedPipe {
        rendezvous: PipeRendezvous(PipePlace {
            path: plan.path.to_path_buf(),
            dir: plan.dir.to_path_buf(),
            record,
        }),
        listener,
        durability,
    })
}

/// The start-up dial (module docs).
fn dial_existing(plan: &PipePlan<'_>, session: &str) -> Result<(), PublishRefusal> {
    let record = match read_record(plan.kind, plan.path) {
        Ok(record) => record,
        Err(RecordFault::Missing) => return Ok(()),
        Err(RecordFault::Unreadable(e)) => {
            return Err(PublishRefusal::Impostor(format!("it cannot be read: {e}")))
        }
        Err(RecordFault::NotARecord) => {
            return Err(PublishRefusal::Impostor(
                "a file that is not a rendezvous record".to_owned(),
            ))
        }
    };
    match open_verified(&record.pipe) {
        Ok(_) | Err(DialError::Busy) => Err(PublishRefusal::Running),
        // The publish replaces it (`StagedWrite`), waiting for a reader that
        // holds it: a scanner reading a stale record is held open, never an
        // impostor.
        Err(DialError::NotFound) => {
            tracing::info!(
                target: "global",
                "replacing a stale rendezvous at {} (nothing answered)",
                plan.path.display()
            );
            Ok(())
        }
        // A pipe of another logon session admits that session alone.
        Err(DialError::Open(_)) if record.session != session => Err(PublishRefusal::Running),
        Err(e) => Err(PublishRefusal::Impostor(e.to_string())),
    }
}

impl PipeRendezvous {
    /// Where the record is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// What a watch compares, without the removal on drop.
    #[must_use]
    pub fn place(&self) -> PipePlace {
        self.0.clone()
    }

    /// See [`PipePlace::check`].
    ///
    /// # Errors
    ///
    /// As [`PipePlace::check`].
    pub fn check(&self) -> Result<(), String> {
        self.0.check()
    }
}

impl PipePlace {
    /// Where the record is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `Ok` while the record this server wrote is still at its path;
    /// otherwise what happened, in the operator's words.
    ///
    /// # Errors
    ///
    /// The record or its directory was removed, or the path now holds
    /// something else.
    pub fn check(&self) -> Result<(), String> {
        match std::fs::read(&self.path) {
            Ok(bytes) if bytes == self.record => Ok(()),
            Ok(_) => Err("was replaced by something else".to_owned()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if self.dir.is_dir() {
                    Err("was removed".to_owned())
                } else {
                    Err("was removed with its directory".to_owned())
                }
            }
            Err(e) => Err(format!("can no longer be read: {e}")),
        }
    }
}

impl Drop for PipeRendezvous {
    /// Remove the record only if it is still the one this server wrote.
    fn drop(&mut self) {
        if self.check().is_ok() {
            if let Err(e) = std::fs::remove_file(&self.0.path) {
                tracing::warn!(
                    "the rendezvous {} could not be removed: {e}",
                    self.0.path.display()
                );
            }
        }
    }
}

/// Why a record could not be read.
#[derive(Debug)]
pub enum RecordFault {
    /// No file is at the path: nothing of this kind is published.
    Missing,
    /// The file is there and cannot be read.
    Unreadable(io::Error),
    /// The file is not a record of the kind read.
    NotARecord,
}

/// Read the record of `kind` at `path`.
///
/// # Errors
///
/// [`RecordFault`].
pub fn read_record(kind: RecordKind, path: &Path) -> Result<Record, RecordFault> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(RecordFault::Missing),
        Err(e) => return Err(RecordFault::Unreadable(e)),
    };
    Record::parse(kind, &bytes).ok_or(RecordFault::NotARecord)
}

/// Why a client could not reach the server a record names.
#[derive(Debug)]
pub enum DialFault {
    /// No record: the server is not running.
    NotRunning,
    /// The record cannot be read: why.
    Unreadable(String),
    /// The file at the path is not a record of the kind read.
    NotARecord,
    /// The record is another logon session's: its server admits that
    /// session alone, and is not dialled.
    OtherSession,
    /// The record names a pipe nothing listens on: a server stopped without
    /// removing it.
    Stale,
    /// The peer check refused the pipe: why.
    Refused(String),
    /// Anything else: why.
    Unreachable(String),
}

/// Read the record of `kind` at `path` and open the pipe it names through
/// the peer check. A busy pipe is waited for no later than `deadline`.
///
/// # Errors
///
/// [`DialFault`].
pub fn dial(
    kind: RecordKind,
    path: &Path,
    deadline: Option<Instant>,
) -> Result<VerifiedPipe, DialFault> {
    let record = match read_record(kind, path) {
        Ok(record) => record,
        Err(RecordFault::Missing) => return Err(DialFault::NotRunning),
        Err(RecordFault::Unreadable(e)) => {
            return Err(DialFault::Unreadable(format!(
                "{} cannot be read: {e}",
                path.display()
            )))
        }
        Err(RecordFault::NotARecord) => return Err(DialFault::NotARecord),
    };
    let session = current_logon_sid().map_err(|e| {
        DialFault::Unreachable(format!("this sign-in session cannot be identified: {e}"))
    })?;
    if record.session != session.as_str() {
        return Err(DialFault::OtherSession);
    }
    let opened = match deadline {
        Some(deadline) => open_verified_by(&record.pipe, deadline),
        None => open_verified(&record.pipe),
    };
    match opened {
        Ok(pipe) => Ok(pipe),
        Err(DialError::NotFound) => Err(DialFault::Stale),
        Err(DialError::Refused(e)) => Err(DialFault::Refused(e.to_string())),
        Err(e @ (DialError::Busy | DialError::Open(_) | DialError::Sid(_))) => {
            Err(DialFault::Unreachable(e.to_string()))
        }
    }
}
