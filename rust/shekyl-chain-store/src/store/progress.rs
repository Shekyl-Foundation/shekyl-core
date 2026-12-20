// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the writable open of a store reports while it works.
//!
//! The open of a file a stop did not close is a repair: the engine reads
//! the whole file three times (`redb-4.6.0` `db.rs`, `do_repair`), so its
//! length follows the file's size and the disk under it, and no bound set
//! beforehand holds on every machine. A caller that must show a supervisor
//! it is not hung (the Windows service's start checkpoints, RT-W14) takes
//! the work itself instead: each read and write the open makes of the file
//! ([`OpenStep::Io`]), and the repair's marks ([`OpenStep::Repair`]). An
//! open that creates the file also says when the creation is not confirmed
//! durable ([`OpenStep::CreateUnconfirmed`]), which the caller logs. The
//! reports are made on the opening thread, by the work they report, and
//! end when the open returns.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use shekyl_os_account::private_file::Unconfirmed;

use crate::backend::Gate;

/// One step of an open's work, as [`OpenProgress`] reports it.
#[derive(Debug)]
pub enum OpenStep {
    /// The engine is repairing the file, which a stop did not close, and
    /// has done this fraction of it: `0.0` as it starts, then after each
    /// of its whole-file reads.
    Repair {
        /// The engine's own fraction, from `0.0` below `1.0`.
        done: f64,
    },
    /// A read or a write of the file.
    Io,
    /// The open created the file, and that it survives a power loss is not
    /// confirmed, for this reason.
    CreateUnconfirmed(Unconfirmed),
}

/// Where an open reports its [`OpenStep`]s.
#[derive(Clone)]
pub struct OpenProgress(Arc<dyn Fn(OpenStep) + Send + Sync>);

impl OpenProgress {
    /// Report to `observer`, on the opening thread. It is called at each
    /// read and write of the file while the store opens, so it must be
    /// cheap: one that reports onward should keep its own pace.
    pub fn to(observer: impl Fn(OpenStep) + Send + Sync + 'static) -> Self {
        Self(Arc::new(observer))
    }

    /// Report to no one.
    #[must_use]
    pub fn none() -> Self {
        Self::to(|_| {})
    }

    pub(crate) fn report(&self, step: OpenStep) {
        (self.0)(step);
    }

    /// The gate an open's file is read and written through, reporting each
    /// as [`OpenStep::Io`] until the returned [`Armed`] is dropped.
    pub(super) fn gate(&self) -> (IoReports, Armed) {
        let armed = Arc::new(AtomicBool::new(true));
        (
            IoReports {
                progress: self.clone(),
                armed: Arc::clone(&armed),
            },
            Armed(armed),
        )
    }
}

impl fmt::Debug for OpenProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenProgress")
    }
}

/// The gate of a store's file that reports its reads and writes while the
/// open that made it is under way. The file stays behind it for the life
/// of the store, so once the open returns each read costs one load.
#[derive(Debug)]
pub(super) struct IoReports {
    progress: OpenProgress,
    armed: Arc<AtomicBool>,
}

impl IoReports {
    fn io(&self) {
        if self.armed.load(Ordering::Relaxed) {
            self.progress.report(OpenStep::Io);
        }
    }
}

impl Gate for IoReports {
    fn read(&self) {
        self.io();
    }

    fn write(&self) -> std::io::Result<()> {
        self.io();
        Ok(())
    }
}

/// While this lives, [`IoReports`] reports; the open drops it as it
/// returns, by any path.
pub(super) struct Armed(Arc<AtomicBool>);

impl Drop for Armed {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}
