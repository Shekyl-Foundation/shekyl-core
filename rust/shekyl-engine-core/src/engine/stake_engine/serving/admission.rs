// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What admits a serving host's start in this process
//! (`TOR_PERSONA_HOST_ROUND.md` §1.2).
//!
//! One persona's Tor runs in a process at a time. A host starts on a
//! [`Predecessor`]: the first start of the process, or the witness that
//! the host before it has gone. The witness outlives the serving task that
//! was given it, and the next task may belong to another wallet opened in
//! the same process, so it is kept here, for the process.
//!
//! A host whose Tor could not be proven gone leaves nothing here, and no
//! host starts in this process again. Restarting the wallet ends that Tor
//! with the process, and the new process starts unclaimed.

use std::sync::{Mutex, PoisonError};

use shekyl_p_host::{FirstInProcess, OnionDropped, Predecessor, StillUp};

/// Where a process stands.
enum Standing {
    /// No host has started.
    Unclaimed,
    /// The last host has gone, or its start failed: this admits the next.
    Free(Predecessor),
    /// A host holds the admission: it is starting, running or stopping.
    Held,
    /// A host's Tor could not be proven gone.
    Lost,
}

/// The holder of what admits a start. Production has one, the process's
/// ([`Admission::of_process`]).
pub(crate) struct Admission {
    standing: Mutex<Standing>,
}

static OF_PROCESS: Admission = Admission {
    standing: Mutex::new(Standing::Unclaimed),
};

/// Why no start is admitted now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// Another host in this process holds the admission.
    Held,
    /// A host's Tor could not be proven gone. Nothing mends it but a
    /// restart of the wallet.
    Lost,
}

impl Admission {
    /// The process's one holder.
    pub(crate) fn of_process() -> &'static Self {
        &OF_PROCESS
    }

    /// A holder of a test's own, admitted as a process's first start is:
    /// tests in one binary start hosts side by side, and none of them
    /// launches a Tor.
    #[cfg(test)]
    pub(crate) fn for_test() -> &'static Self {
        Box::leak(Box::new(Self {
            standing: Mutex::new(Standing::Free(Predecessor::First(
                FirstInProcess::for_test(),
            ))),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Standing> {
        // Held across assignments only.
        self.standing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take what admits a start.
    pub(crate) fn claim(&self) -> Result<Predecessor, NotAdmitted> {
        let mut standing = self.lock();
        match std::mem::replace(&mut *standing, Standing::Held) {
            Standing::Free(predecessor) => Ok(predecessor),
            Standing::Unclaimed => match FirstInProcess::take() {
                Some(first) => Ok(Predecessor::First(first)),
                // Something else in this process took the first start, and
                // nothing here knows how it stands.
                None => {
                    *standing = Standing::Lost;
                    Err(NotAdmitted::Lost)
                }
            },
            Standing::Held => Err(NotAdmitted::Held),
            Standing::Lost => {
                *standing = Standing::Lost;
                Err(NotAdmitted::Lost)
            }
        }
    }

    /// A start failed and handed its predecessor back.
    pub(crate) fn hand_back(&self, predecessor: Predecessor) {
        *self.lock() = Standing::Free(predecessor);
    }

    /// The host that held the admission has shut down.
    pub(crate) fn settle(
        &self,
        shutdown: Result<OnionDropped, StillUp>,
    ) -> Result<(), NotAdmitted> {
        let mut standing = self.lock();
        match shutdown {
            Ok(dropped) => {
                *standing = Standing::Free(Predecessor::Dropped(dropped));
                Ok(())
            }
            Err(_still_up) => {
                *standing = Standing::Lost;
                Err(NotAdmitted::Lost)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **One host holds the admission at a time, and a failed start hands
    /// it back.** A second claim while the first is held is refused; after
    /// the hand-back one claim is admitted and the next refused again.
    /// Fails if two hosts can be admitted at once, or a failed start leaves
    /// the process unable to serve. What a shutdown settles needs a host to
    /// mint its witness, and is the serving task's lifecycle tests'.
    #[test]
    fn one_host_is_admitted_and_a_failed_start_hands_it_back() {
        let admission = Admission::for_test();
        let first = admission.claim().expect("the first start");
        assert_eq!(admission.claim().err(), Some(NotAdmitted::Held));

        admission.hand_back(first);
        let _held = admission.claim().expect("handed back");
        assert_eq!(admission.claim().err(), Some(NotAdmitted::Held));
    }
}
