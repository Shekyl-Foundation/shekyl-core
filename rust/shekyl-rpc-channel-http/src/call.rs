// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One connection's running call, as its handler and its reader share it
//! (`RPC_CHANNEL.md` §6.3).
//!
//! The method table says what a hang-up does to each method
//! ([`OnHangUp`]) and how long it may run. The handler tells its
//! connection which kind of call is running ([`CallWatch::begin`]), and
//! the connection's reader acts on it: the channel's reader is
//! [`crate::message::OneMessage`], and a host's plaintext reader is its
//! own.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Waker};
use std::time::Duration;

use shekyl_rpc_types::method::OnHangUp;
use tokio::sync::watch;

/// One connection's running call, as its handler and its reader share it.
#[derive(Clone, Debug, Default)]
pub struct CallWatch {
    watched: Arc<Mutex<Watched>>,
    /// The listener has been told to stop.
    stop: Arc<watch::Sender<bool>>,
}

/// What a connection's reader knows of the call its handler is running:
/// the two columns of the method's row that are the connection's to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    /// What a hang-up does to the call.
    pub on_hang_up: OnHangUp,
    /// The call's own limit (`RpcMethod::WITHIN`). The channel's reader
    /// sends progress records for the call no longer than this
    /// (`RPC_CHANNEL.md` `RT-O38`, `RT-O39`).
    pub within: Duration,
}

#[derive(Debug, Default)]
struct Watched {
    /// The running call; `None` while no method runs.
    running: Option<Running>,
    /// A call has run and is done.
    done: bool,
    /// The reader's waker, for when the kind changes.
    reader: Option<Waker>,
}

impl CallWatch {
    /// A call of this kind, with this limit, runs on the connection until
    /// the value returned is dropped.
    pub fn begin(&self, on_hang_up: OnHangUp, within: Duration) -> RunningCall {
        self.update(|watched| watched.running = Some(Running { on_hang_up, within }));
        RunningCall(self.clone())
    }

    /// The running call. The reader is woken when it changes.
    pub fn running(&self, cx: &Context<'_>) -> Option<Running> {
        self.read(cx).running
    }

    /// Whether a hang-up is kept from hyper on a connection that carries
    /// one call: while the call runs, if it finishes, and while any call is
    /// answered. The reader is woken when this may have changed.
    pub fn holds(&self, cx: &Context<'_>) -> bool {
        let watched = self.read(cx);
        match watched.running {
            Some(running) => running.on_hang_up == OnHangUp::Finishes,
            None => watched.done,
        }
    }

    fn read(&self, cx: &Context<'_>) -> MutexGuard<'_, Watched> {
        let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
        watched.reader = Some(cx.waker().clone());
        watched
    }

    /// The listener is stopping: no request follows the running one.
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    /// Completes once the listener is stopping.
    pub async fn stopping(&self) {
        // The sender is this value's own, so the wait ends only at the stop.
        drop(self.stop.subscribe().wait_for(|&stop| stop).await);
    }

    fn update(&self, change: impl FnOnce(&mut Watched)) {
        let reader = {
            let mut watched = self.watched.lock().unwrap_or_else(PoisonError::into_inner);
            change(&mut watched);
            watched.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

/// A call in progress on a connection. Dropped when the call is done.
///
/// Hold it until the answer is built. Dropping it at the `let` tells the
/// connection the call has already finished.
#[must_use = "hold this until the call is done; dropping it ends the watch"]
#[derive(Debug)]
pub struct RunningCall(CallWatch);

impl Drop for RunningCall {
    fn drop(&mut self) {
        self.0.update(|watched| {
            watched.running = None;
            watched.done = true;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use super::*;

    /// **A reader that carries one call holds its hang-up** while a call
    /// that finishes runs and while any call is answered, and lets it
    /// through for a call that ends with its caller and before any call.
    /// Red edit: answer `false` in `holds` once no call runs, and the
    /// answered call's hang-up is let through.
    #[test]
    fn a_hang_up_is_held_for_a_call_that_finishes_and_for_an_answer() {
        let cx = Context::from_waker(Waker::noop());
        let watch = CallWatch::default();
        assert!(!watch.holds(&cx), "no call has run");
        assert_eq!(watch.running(&cx), None);

        let ends = watch.begin(OnHangUp::Ends, Duration::from_secs(3));
        assert!(!watch.holds(&cx), "a call that ends with its caller");
        assert_eq!(
            watch.running(&cx),
            Some(Running {
                on_hang_up: OnHangUp::Ends,
                within: Duration::from_secs(3)
            })
        );
        drop(ends);
        assert!(watch.holds(&cx), "its answer is being written");

        let finishes = watch.begin(OnHangUp::Finishes, Duration::from_secs(3));
        assert!(watch.holds(&cx), "a call that finishes");
        drop(finishes);
        assert_eq!(watch.running(&cx), None);
        assert!(watch.holds(&cx));
    }

    /// **A change of the running call wakes the reader that last asked.**
    /// Red edit: drop the wake in `update`, and the count stays at zero.
    #[test]
    fn the_reader_is_woken_when_the_call_changes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::task::Wake;

        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let cx = Context::from_waker(&waker);
        let watch = CallWatch::default();
        assert_eq!(watch.running(&cx), None);
        let call = watch.begin(OnHangUp::Ends, Duration::from_secs(1));
        assert_eq!(count.0.load(Ordering::SeqCst), 1, "woken at the start");
        let _asked = watch.running(&cx);
        drop(call);
        assert_eq!(count.0.load(Ordering::SeqCst), 2, "woken at the end");
    }
}
