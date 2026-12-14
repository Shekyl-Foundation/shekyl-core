// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The engine's file, with a [`Gate`] in front of its reads and writes.
//!
//! redb takes a [`redb::StorageBackend`] for a writable open it is handed
//! the file of. [`Gated`] is redb's own [`redb::backends::FileBackend`]
//! with a gate that sees each read and each write before it reaches the
//! file, and may refuse the write. Its length, its sync and its locks are
//! the file backend's, so the engine takes its lock on the file as it does
//! through a path. Two gates use it: the claim probe, which refuses every
//! write ([`crate::creation`]), and an open's progress, which reports each
//! read and write while the store opens ([`crate::store::OpenProgress`]).

use std::fmt::Debug;
use std::io;
use std::ops::Bound;

use redb::backends::FileBackend;

/// What a [`Gated`] file does before each read and each write.
pub(crate) trait Gate: Debug + Send + Sync + 'static {
    /// Before a read of the file.
    fn read(&self);

    /// Before a write, a length change or a sync of the file. `Err` refuses
    /// it, and the engine sees that error.
    fn write(&self) -> io::Result<()>;
}

/// The engine's file backend, behind `G`.
#[derive(Debug)]
pub(crate) struct Gated<G> {
    file: FileBackend,
    gate: G,
}

impl<G> Gated<G> {
    /// `file`, behind `gate`.
    pub(crate) const fn new(file: FileBackend, gate: G) -> Self {
        Self { file, gate }
    }
}

impl<G: Gate> redb::StorageBackend for Gated<G> {
    fn len(&self) -> io::Result<u64> {
        self.file.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.gate.read();
        self.file.read(offset, out)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.gate.write()?;
        self.file.set_len(len)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.gate.write()?;
        self.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.gate.write()?;
        self.file.write(offset, data)
    }

    fn close(&self) -> io::Result<()> {
        self.file.close()
    }

    fn try_lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, redb::BackendError> {
        self.file.try_lock_range(start, end)
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, redb::BackendError> {
        self.file.try_lock_shared_range(start, end)
    }

    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), redb::BackendError> {
        self.file.lock_range(start, end)
    }

    fn lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<(), redb::BackendError> {
        self.file.lock_shared_range(start, end)
    }

    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), redb::BackendError> {
        self.file.unlock_range(start, end)
    }

    fn query_lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, redb::BackendError> {
        self.file.query_lock_range(start, end)
    }
}
