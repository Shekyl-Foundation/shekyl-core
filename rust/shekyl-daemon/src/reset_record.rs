// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The console key's reset's result, from the service that ran it to the
//! administrator who asked for it (IG-Q88; Rick, 2026-12-15).
//!
//! On Windows the reset runs in the network's service, which the service
//! manager starts with the reset as its one start argument. The service
//! reports a clean stop whatever the reset's end, so the failure actions
//! never start the node, and its result goes in this record in the
//! network's folder: its exit status and the lines it said. The run at the
//! console reads the record, checks that its owner is the network's service
//! account, prints the reset's own code and words, and removes it.
//!
//! The record is a console file: its owner, the service's account, reads
//! and writes it, and Administrators read it. The console run bounds what
//! it reads before it reads it: the record is not trusted for its size or
//! its form.

/// The record's name in the network's folder.
#[cfg(windows)]
pub(crate) const RECORD_FILE: &str = "console-key-reset.result";

/// The lock a console run holds through its whole reset, from removing an
/// earlier record to removing its own: a second console run for the same
/// network is refused, and never takes or removes the first one's result.
/// It is not the data directory's lock, which the service takes for the
/// reset itself. The file stays, as that lock's does.
#[cfg(windows)]
pub(crate) const LOCK_FILE: &str = "console-key-reset.lock";

/// The most a record holds, in bytes: lines past it are left in the
/// service's log, and a longer record is refused.
pub(crate) const RECORD_MAX: usize = 64 * 1024;

/// The record's first line: what it is, and its form's version.
const HEADER: &str = "shekyld console-key-reset result 1";

/// The line before the exit status.
const STATUS: &str = "status ";

/// What the line in place of the ones past [`RECORD_MAX`] says.
const MORE: &str = "(more lines are in the service's log)";

/// The reset's end, as the service reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    /// The reset's exit status: 0 done, otherwise its refusal or failure.
    pub(crate) status: i32,
    /// What it said, a line each.
    pub(crate) lines: Vec<String>,
}

impl Record {
    /// The record's bytes: at most [`RECORD_MAX`], the lines that do not
    /// fit replaced by one that says where they are.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut text = format!("{HEADER}\n{STATUS}{}\n", self.status);
        // Room for the line that says some were left out.
        let room = RECORD_MAX - MORE.len() - 1;
        for line in self.lines.iter().flat_map(|line| line.lines()) {
            if text.len() + line.len() + 1 > room {
                text.push_str(MORE);
                text.push('\n');
                break;
            }
            text.push_str(line);
            text.push('\n');
        }
        text.into_bytes()
    }

    /// The record in `bytes`.
    ///
    /// # Errors
    ///
    /// The bytes are longer than [`RECORD_MAX`], not UTF-8, or not a
    /// record of this form: what is wrong, in words.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > RECORD_MAX {
            return Err(format!(
                "it is {} bytes, more than a record's {RECORD_MAX}",
                bytes.len()
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "it is not UTF-8 text".to_owned())?;
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err("it does not begin as a reset's record".to_owned());
        }
        let status = lines
            .next()
            .and_then(|line| line.strip_prefix(STATUS))
            .and_then(|status| status.parse::<i32>().ok())
            .ok_or_else(|| "it names no exit status".to_owned())?;
        Ok(Self {
            status,
            lines: lines.map(str::to_owned).collect(),
        })
    }
}

/// Write `record` at `path` as the service's console file, replacing one
/// there.
///
/// # Errors
///
/// The write failed.
#[cfg(windows)]
pub(crate) fn write(path: &std::path::Path, record: &Record) -> Result<(), String> {
    shekyl_os_account::private_file::replace_console(path, &record.encode())
        .map(drop)
        .map_err(|error| error.to_string())
}

/// The record at `path`, owned by `owner`: `None` when there is none.
///
/// # Errors
///
/// Its owner is another account, it is longer than [`RECORD_MAX`], it
/// cannot be read, or it is not a record: what is wrong, in words.
#[cfg(windows)]
pub(crate) fn read(
    path: &std::path::Path,
    owner: &shekyl_win_sec::SidString,
) -> Result<Option<Record>, String> {
    let found = match shekyl_win_sec::rendezvous::owner_of(path) {
        Ok(found) => found,
        Err(_) if !path.exists() => return Ok(None),
        Err(error) => return Err(format!("its owner cannot be read: {error}")),
    };
    if found != *owner {
        return Err(format!(
            "it belongs to {}, not to the service's account {}",
            found.as_str(),
            owner.as_str()
        ));
    }
    let len = std::fs::metadata(path)
        .map_err(|error| format!("it cannot be read: {error}"))?
        .len();
    if usize::try_from(len).map_or(true, |len| len > RECORD_MAX) {
        return Err(format!(
            "it is {len} bytes, more than a record's {RECORD_MAX}"
        ));
    }
    match shekyl_os_account::private_file::read_console(path) {
        Ok(Some(bytes)) => Record::decode(&bytes).map(Some),
        Ok(None) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// The console run's lock in the network's `folder`, held until the file
/// is dropped.
///
/// # Errors
///
/// Another console run holds it, or it cannot be opened or locked: what
/// is wrong, in words.
#[cfg(windows)]
pub(crate) fn hold(folder: &std::path::Path) -> Result<std::fs::File, String> {
    let path = folder.join(LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("its lock {} cannot be opened: {e}", path.display()))?;
    match shekyl_win_sec::lock::try_lock_exclusive(&file) {
        Ok(true) => Ok(file),
        Ok(false) => Err(
            "another reset of this network's console key is running; wait until it ends, then \
             run this again"
                .to_owned(),
        ),
        Err(e) => Err(format!("its lock {} cannot be taken: {e}", path.display())),
    }
}

/// Remove the record at `path`; one that is not there is removed.
///
/// # Errors
///
/// The removal failed.
#[cfg(windows)]
pub(crate) fn remove(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record reads back as written; anything else is refused, never
    /// read as a result. Red edit: drop the header check, and a stray file
    /// beginning `status 0` reads as a reset done.
    #[test]
    fn a_record_reads_back_and_nothing_else_does() {
        let record = Record {
            status: 2,
            lines: vec![
                "`rpc-console-key-reset` cannot run as this account [code from machine]".to_owned(),
                "two\nlines".to_owned(),
            ],
        };
        let decoded = Record::decode(&record.encode()).expect("a record");
        assert_eq!(decoded.status, 2);
        assert_eq!(
            decoded.lines,
            [
                "`rpc-console-key-reset` cannot run as this account [code from machine]",
                "two",
                "lines"
            ]
        );
        for refused in [
            &b"status 0\n"[..],
            b"shekyld console-key-reset result 1\nstatus x\n",
            b"shekyld console-key-reset result 1\n",
            b"shekyld console-key-reset result 2\nstatus 0\n",
            b"shekyld console-key-reset result 1\nstatus 0\n\xff\n",
        ] {
            assert!(Record::decode(refused).is_err(), "{refused:?}");
        }
        let long = vec![b'a'; RECORD_MAX + 1];
        assert!(Record::decode(&long).unwrap_err().contains("more than"));
    }

    /// A reset that says more than a record holds keeps what fits, and the
    /// record says where the rest is. Red edit: drop the bound, and a
    /// long transcript makes a record its reader refuses.
    #[test]
    fn a_long_transcript_fits_a_record() {
        let record = Record {
            status: 1,
            lines: vec!["x".repeat(1000); 100],
        };
        let bytes = record.encode();
        assert!(bytes.len() <= RECORD_MAX, "{}", bytes.len());
        let decoded = Record::decode(&bytes).expect("a record");
        assert_eq!(decoded.status, 1);
        assert_eq!(decoded.lines.last().map(String::as_str), Some(MORE));
        assert!(decoded.lines.len() < 100);
    }
}
