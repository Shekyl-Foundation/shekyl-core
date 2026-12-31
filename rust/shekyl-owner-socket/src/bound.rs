// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The socket one bind made, and the removal that takes only that file.
//!
//! The bind records the file under the directory lock
//! ([`BoundSocket`]). A stop removes the name only while it is still that
//! file, through the directory held since the bind. The watch of a daemon's
//! owner socket compares against the same record ([`BoundFile`]), not a
//! later stat of the path.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;

use rustix::fs::{statat, unlinkat, AtFlags};

use super::socket::{lock_within_bound, same_file, LockWait};
use super::SOCKET_PROBE_BOUND;

/// The socket one bind made: the directory it was bound in, held open from
/// the bind, its name there, and the file it was at the bind. A listener
/// removes its socket through this when it stops, so it removes only the
/// socket it made. Another listener may have replaced a socket that was
/// removed under this one, at the same name.
pub struct BoundSocket {
    dir: File,
    name: OsString,
    made: rustix::fs::Stat,
}

/// The file a bind made, as device and inode. Captured under the directory
/// lock, which is the only moment the name is known to be this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundFile {
    device: u64,
    inode: u64,
}

impl BoundFile {
    /// The file `stat` names.
    pub(crate) fn of_stat(stat: &rustix::fs::Stat) -> Self {
        // `st_dev` and `st_ino` are `u64` on Linux and FreeBSD and a narrower
        // integer on macOS. The conversion is the widen, and a no-op where
        // the libc type is already `u64`.
        #[allow(
            clippy::useless_conversion,
            reason = "device and inode are u64 on Linux and FreeBSD, narrower on macOS"
        )]
        let device = u64::try_from(stat.st_dev).expect("a device id fits u64");
        #[allow(
            clippy::useless_conversion,
            reason = "device and inode are u64 on Linux and FreeBSD, narrower on macOS"
        )]
        let inode = u64::try_from(stat.st_ino).expect("an inode fits u64");
        Self { device, inode }
    }

    /// Whether `meta` is this file. `std`'s device and inode are the same
    /// numbers the bind recorded.
    #[must_use]
    pub fn is(&self, meta: &std::fs::Metadata) -> bool {
        meta.dev() == self.device && meta.ino() == self.inode
    }
}

/// What [`BoundSocket::remove`] did.
#[derive(Debug)]
pub enum Removal {
    /// The name was still the socket this bind made, and it was removed.
    Removed,
    /// Nothing is at the name.
    Absent,
    /// The name is another file now, another listener's socket among them,
    /// and it is left as it is.
    Replaced,
    /// The directory was not taken within [`SOCKET_PROBE_BOUND`], or a call
    /// on it failed. Nothing was removed; a socket of this bind's left
    /// there is a stopped server's, and the next start removes it.
    NotRemoved(io::Error),
}

impl BoundSocket {
    /// The socket just bound: `dir` is the directory held since the
    /// decision, `name` is the socket's name in it, and `made` is that
    /// file, read under the lock.
    pub(crate) fn new(dir: File, name: OsString, made: rustix::fs::Stat) -> Self {
        Self { dir, name, made }
    }

    /// The file this bind made.
    #[must_use]
    pub fn file(&self) -> BoundFile {
        BoundFile::of_stat(&self.made)
    }

    /// Remove the socket this bind made, and nothing else.
    ///
    /// Through the directory held since the bind, under its lock, as a
    /// start takes it: a start in another process holds the lock from its
    /// decision to its listen, so it cannot replace the socket between this
    /// look and this removal. The name is removed only while it is the file
    /// the bind made, the same device and inode.
    ///
    /// Call it before the listener closes. An open listener keeps its
    /// socket's inode, so a socket bound at this name since cannot carry
    /// the same device and inode; once the listener is closed, it can.
    pub fn remove(&self) -> Removal {
        match lock_within_bound(&self.dir) {
            Ok(()) => {}
            Err(LockWait::TimedOut) => {
                return Removal::NotRemoved(io::Error::new(
                    ErrorKind::WouldBlock,
                    format!(
                        "another start held the socket directory for longer than {SOCKET_PROBE_BOUND:?}"
                    ),
                ));
            }
            Err(LockWait::Failed(error)) => return Removal::NotRemoved(error),
        }
        let removal = match statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) if same_file(&found, &self.made) => {
                match unlinkat(&self.dir, &self.name, AtFlags::empty()) {
                    Ok(()) => Removal::Removed,
                    Err(error) if error.kind() == ErrorKind::NotFound => Removal::Absent,
                    Err(error) => Removal::NotRemoved(error.into()),
                }
            }
            Ok(_) => Removal::Replaced,
            Err(error) if error.kind() == ErrorKind::NotFound => Removal::Absent,
            Err(error) => Removal::NotRemoved(error.into()),
        };
        // A failed unlock is released when the descriptor closes, with the
        // listener that owns this.
        drop(self.dir.unlock());
        removal
    }
}

impl std::fmt::Debug for BoundSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A stat is not `Debug` on every backend, and the name is the
        // listener's to say.
        f.debug_struct("BoundSocket").finish_non_exhaustive()
    }
}
