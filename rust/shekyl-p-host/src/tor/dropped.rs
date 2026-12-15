// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What admits a persona's start, and what its stop proves
//! (`TOR_PERSONA_HOST_ROUND.md` §1.2, `TSR-Q25`).
//!
//! One process serves one persona at a time. The next persona's Tor may
//! start only once the one before it has exited, so that two onions of one
//! wallet are never up together from one process. That is held by type: a
//! start takes a [`Predecessor`], and there are two ways to hold one.

use std::sync::atomic::{AtomicBool, Ordering};

/// This persona's Tor has exited, so its onion answers nobody.
///
/// Minted only by the host's shutdown, and only once its instance's run
/// has returned: on every path out of its loop the instance waits for its
/// Tor to be reaped, and kills it past the grace. An instance that never
/// launched a Tor returns the same way, and its onion was never up.
///
/// It does not say the directories have forgotten the descriptor. They
/// hold it for up to three hours after the exit, and a caller in that time
/// gets no introduction. The next persona waits on the exit, never on the
/// descriptor's expiry.
#[must_use]
pub struct OnionDropped {
    _minted_by_shutdown: (),
}

impl OnionDropped {
    pub(crate) fn minted_by_shutdown() -> Self {
        Self {
            _minted_by_shutdown: (),
        }
    }
}

impl std::fmt::Debug for OnionDropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnionDropped")
    }
}

/// Nothing proves this persona's Tor has exited: its instance's task
/// panicked or was cancelled, so its run never returned.
///
/// No persona can start in this process again. The remedy is to restart
/// the wallet: its exit closes the control connection that owns the Tor,
/// which ends it, and the new process starts its first persona afresh.
pub struct StillUp {
    _private: (),
}

impl StillUp {
    pub(crate) fn unproven() -> Self {
        Self { _private: () }
    }
}

impl std::fmt::Debug for StillUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StillUp")
    }
}

impl std::fmt::Display for StillUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the persona's Tor could not be shown to have exited; restart the wallet before serving again",
        )
    }
}

impl std::error::Error for StillUp {}

/// This process has served no persona yet.
///
/// One exists per process: [`Self::take`] returns it once and `None`
/// after.
#[must_use]
pub struct FirstInProcess {
    _once_per_process: (),
}

/// Whether this process's [`FirstInProcess`] has been taken.
static FIRST_TAKEN: AtomicBool = AtomicBool::new(false);

impl FirstInProcess {
    /// This process's one witness that it has served no persona, and
    /// `None` once it has been taken.
    pub fn take() -> Option<Self> {
        if FIRST_TAKEN.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(Self {
                _once_per_process: (),
            })
        }
    }

    /// A witness for a test, which starts many hosts in one process and
    /// stands for a new process each time.
    #[cfg(any(test, feature = "test-signer"))]
    pub fn for_test() -> Self {
        Self {
            _once_per_process: (),
        }
    }
}

impl std::fmt::Debug for FirstInProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FirstInProcess")
    }
}

/// What admits a start: the first persona this process serves, or the one
/// before it gone.
///
/// A caller left with neither after a shutdown that returned [`StillUp`]
/// has nothing to start with, so no start compiles into that path.
#[derive(Debug)]
pub enum Predecessor {
    /// No persona has been served by this process.
    First(FirstInProcess),
    /// The persona served before this one has exited.
    Dropped(OnionDropped),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A process holds one `FirstInProcess`.** The first take yields it
    /// and every later one yields nothing, so a second persona cannot start
    /// as if it were the first. Fails if the take can be repeated.
    #[test]
    fn the_first_in_process_is_taken_once() {
        // Other tests in this binary use `for_test`, never `take`, so the
        // process's one witness is this test's to take.
        assert!(FirstInProcess::take().is_some());
        assert!(FirstInProcess::take().is_none());
        assert!(FirstInProcess::take().is_none());
    }
}
