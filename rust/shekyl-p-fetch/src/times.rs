// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How long each step of one fetch took.

use std::time::Duration;

use tokio::time::Instant;

/// The time one fetch spent, step by step. A step the fetch never reached
/// is `None`; the step it ended in has the time up to that end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FetchTimes {
    /// The proxy's connection and its CONNECT reply: for an onion target,
    /// the circuit and the rendezvous with `P`. `None` too when there was
    /// no proxy to dial.
    pub dial: Option<Duration>,
    /// The request's bytes out, and the response head in and checked: a
    /// head that is refused ends the fetch here.
    pub head: Option<Duration>,
    /// The response after its head, to `P`'s close.
    pub body: Option<Duration>,
    /// All of it, the countersignature's check included. The wait for an
    /// in-flight slot is this node's own and is not in it.
    pub total: Duration,
}

/// A step of a fetch.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Step {
    Dial,
    Head,
    Body,
}

/// Times one fetch.
#[derive(Debug)]
pub(crate) struct StepClock {
    started: Instant,
    under_way: Option<(Step, Instant)>,
    times: FetchTimes,
}

impl StepClock {
    /// The fetch starts now.
    pub(crate) fn start() -> Self {
        Self {
            started: Instant::now(),
            under_way: None,
            times: FetchTimes::default(),
        }
    }

    /// `step` starts now, and ends the one under way.
    pub(crate) fn enter(&mut self, step: Step) {
        self.leave();
        self.under_way = Some((step, Instant::now()));
    }

    /// The step under way ends now.
    pub(crate) fn leave(&mut self) {
        if let Some((step, since)) = self.under_way.take() {
            let took = Some(since.elapsed());
            match step {
                Step::Dial => self.times.dial = took,
                Step::Head => self.times.head = took,
                Step::Body => self.times.body = took,
            }
        }
    }

    /// The fetch ends now, and with it the step under way.
    pub(crate) fn stop(mut self) -> FetchTimes {
        self.leave();
        self.times.total = self.started.elapsed();
        self.times
    }
}
