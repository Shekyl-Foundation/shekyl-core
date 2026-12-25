// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The binary check, off the supervisor's worker.
//!
//! [`Action::CheckPin`](shekyl_tor_control_client::supervisor::Action::CheckPin)
//! is not a control request: it has no in-flight number and its input is
//! folded before the drain continues, so a launch it queues still follows
//! it in the same pass. The check itself blocks. A pinned target hashes the
//! bundle's directory. A system target runs `tor --version` and
//! `tor --list-modules` and waits up to their bound
//! ([`shekyl_tor_control_client::binary::ASK_BOUND`]). Either one run on the
//! driver's task would hold the runtime's worker, and with it every other
//! task that worker serves, for the whole check.
//!
//! The check therefore runs on the runtime's blocking pool. The driver
//! awaits that task and folds the same input it folded when the check ran
//! inline. The inbox is read when the drain returns. A stop posted during
//! the check is taken then. The await is not the inbox wait, so it is not
//! classified as a sleep (`TOR_SUPERVISOR.md` §4.11).

use shekyl_tor_control_client::supervisor::Input;

use super::{Drive, PinCheck};
use crate::{classify_pin, Beside, InstanceHost};

impl<H: InstanceHost, B: Beside> Drive<H, B> {
    /// Check the binary the managed Tor launches, off this task's worker.
    ///
    /// The refusal a re-check says, and the move to [`PinCheck::Recheck`],
    /// stay here: they are the driver's, and they run after the check
    /// returns, in the same order as when the check was inline.
    pub(super) async fn check_pin(&mut self) -> Input {
        let source = self.managed.pin.clone();
        let checked = match tokio::task::spawn_blocking(move || source.verify()).await {
            Ok(checked) => checked,
            Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
            Err(join) => panic!("the pin check ended with the runtime: {join}"),
        };
        let input = match checked {
            Ok(binary) => Input::PinAccepted { binary },
            Err(error) => {
                if let Some(said) = self.next_pin.refusal(&error) {
                    self.say(said);
                }
                classify_pin(&error).input
            }
        };
        self.next_pin = PinCheck::Recheck;
        input
    }
}
