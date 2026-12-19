// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The line between a call on the blocking pool and the future that waits
//! for it.
//!
//! A blocking task is not a cancellation point: dropping the future leaves
//! the task reading its connection until the reply or the deadline, and the
//! node answering a caller that has gone. So the future holds a [`Waiter`]
//! and the task a [`Line`]. When the waiter is dropped the line is cut: the
//! connection the task is on ends, which the node reads as a hang-up, and a
//! task that has not sent anything yet sends nothing. What the node then
//! does with the call is the method's to say (`RPC_CHANNEL.md` §6.3): a
//! submission it has read finishes.

use std::sync::{Arc, Mutex, PoisonError};

/// What ends the connection a call is on, from another thread.
#[cfg(unix)]
pub(super) type Cut = super::LocalStream;
/// What ends the connection a call is on, from another thread: the word to
/// the task, which cancels the pipe's I/O as it does at the deadline.
#[cfg(windows)]
pub(super) type Cut = std::sync::mpsc::Sender<super::Event>;

#[derive(Debug, Default)]
enum State {
    /// No connection: not dialled yet, or the exchange is over.
    #[default]
    Idle,
    /// An exchange is under way.
    Open(Cut),
    /// The waiter has gone.
    Dropped,
}

/// The task's end.
#[derive(Clone, Debug, Default)]
pub(super) struct Line(Arc<Mutex<State>>);

/// The future's end: dropping it cuts the line.
#[derive(Debug)]
pub(super) struct Waiter(Line);

/// The waiter has gone, so the call ends here.
#[derive(Debug)]
pub(super) struct Gone;

/// An exchange under way on a line. Dropped when the exchange is over.
#[derive(Debug)]
pub(super) struct Exchange<'a>(&'a Line);

impl Line {
    /// A line and the end that waits.
    pub(super) fn new() -> (Waiter, Self) {
        let line = Self::default();
        (Waiter(line.clone()), line)
    }

    /// Whether somebody still waits.
    pub(super) fn held(&self) -> Result<(), Gone> {
        match *self.state() {
            State::Dropped => Err(Gone),
            State::Idle | State::Open(_) => Ok(()),
        }
    }

    /// Begin the exchange `cut` ends. Nothing has been sent yet.
    pub(super) fn open(&self, cut: Cut) -> Result<Exchange<'_>, Gone> {
        let mut state = self.state();
        if matches!(*state, State::Dropped) {
            return Err(Gone);
        }
        *state = State::Open(cut);
        Ok(Exchange(self))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Exchange<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        if matches!(*state, State::Open(_)) {
            *state = State::Idle;
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let state = std::mem::replace(&mut *self.0.state(), State::Dropped);
        if let State::Open(cut) = state {
            hang_up(&cut);
        }
    }
}

#[cfg(unix)]
fn hang_up(cut: &Cut) {
    // A connection the node has closed already refuses this, and is over.
    let _over = cut.shutdown(std::net::Shutdown::Both);
}

#[cfg(windows)]
fn hang_up(cut: &Cut) {
    // A task that has ended does not hear it, and its pipe is closed.
    let _over = cut.send(super::Event::HungUp);
}
