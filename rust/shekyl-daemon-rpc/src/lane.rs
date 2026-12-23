// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The server's lanes: one thread for each kind of call that waits on
//! another owner without an answer it can await.
//!
//! The RPC's runtime has one blocking thread, and every method's short
//! store and lock reads share it (`run::daemon_rpc_budget`). A call that
//! parks that thread on another owner — the miner joining its workers, a
//! hash waiting for its permit in the processor's budget — would hold every
//! other method behind it for as long as that owner takes. Those calls run
//! on a lane of their own instead, and the handler awaits the answer on an
//! async worker. One slow owner then holds up only the calls of its own
//! kind, which could not answer without it anyway.
//!
//! A lane runs its jobs one at a time, in the order sent. Closing a lane
//! lets the thread finish the job it is in and every job queued by the time
//! it next looks, including a stop a running job detaches as it ends. After
//! the thread has left, [`Lane::run`] answers [`FactsFault::NotReady`] and
//! [`Lane::detach`] runs its job on the caller: that job is a miner's stop,
//! and shutdown is the only caller left to run it.
//!
//! Each lane's thread is a dedicated thread in the process's ledger (D5).
//! [`Lanes`] owns them. Dropping the last copy closes each lane and joins
//! its thread. The close happens before the join, including when a later
//! lane fails to spawn: the thread is waiting on the condvar, and joining
//! it while it is still open never returns.

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use shekyl_thread_ledger::{spawn_dedicated, DedicatedThread, ThreadName};

/// How many calls of one kind a lane holds before the next is refused.
/// The count is the call the thread is in plus the calls waiting for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Depth(u64);

impl Depth {
    /// The count.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// `pow`'s lane. One hash runs, and three wait behind it: a permit the
/// processor's budget has not granted yet must not become an unbounded
/// queue of hashes. The next call is refused at once.
pub const POW_LANE_DEPTH: Depth = Depth(4);

/// Why a lane did not run a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneFault {
    /// The lane's thread has left.
    Ended,
    /// The job panicked.
    Panicked,
    /// The lane already holds `depth` calls.
    Full {
        /// [`Depth::get`] of the lane's depth.
        depth: u64,
    },
}

/// One job on a lane.
type Job = Box<dyn FnOnce() + Send>;

/// The jobs a lane's thread has not run yet, and whether the lane is closing.
struct Inbox {
    jobs: VecDeque<Job>,
    /// The thread is inside a job.
    running: bool,
    /// [`Lane::close`] has been asked. The thread drains `jobs`, then leaves.
    closing: bool,
    /// The thread has left the loop. A later [`Lane::detach`] runs on the caller.
    left: bool,
}

impl Inbox {
    fn held(&self) -> u64 {
        u64::from(self.running) + u64::try_from(self.jobs.len()).unwrap_or(u64::MAX)
    }
}

/// What the lane's thread and its senders share.
struct Shared {
    inbox: Mutex<Inbox>,
    ready: Condvar,
}

impl Shared {
    fn inbox(&self) -> std::sync::MutexGuard<'_, Inbox> {
        self.inbox.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run jobs until the lane is closing and the inbox is empty.
    /// A panic in the loop still marks the lane left, so a later stop
    /// runs on its caller instead of waiting for a thread that is gone.
    fn serve(&self) {
        struct Leave<'a>(&'a Shared);
        impl Drop for Leave<'_> {
            fn drop(&mut self) {
                self.0.inbox().left = true;
            }
        }
        let _left = Leave(self);
        loop {
            let job = {
                let mut inbox = self.inbox();
                loop {
                    if let Some(job) = inbox.jobs.pop_front() {
                        inbox.running = true;
                        break Some(job);
                    }
                    if inbox.closing {
                        // Set under this lock, so a stop that arrives now
                        // sees `left` and runs on its caller instead of
                        // joining a queue the thread will not read.
                        inbox.left = true;
                        return;
                    }
                    inbox = self
                        .ready
                        .wait(inbox)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            if let Some(job) = job {
                job();
                self.inbox().running = false;
            }
        }
    }
}

/// A thread that runs one kind of waiting call, one at a time. A copy is
/// a way to send it jobs; [`LaneThread`] owns the thread.
#[derive(Clone)]
pub struct Lane {
    shared: Arc<Shared>,
    /// `None` accepts every call. `Some` refuses a call that would pass it.
    depth: Option<Depth>,
}

impl Lane {
    /// Tell the thread to leave once it has run the jobs already queued
    /// and any a running job queues before it looks again.
    fn close(&self) {
        let mut inbox = self.shared.inbox();
        inbox.closing = true;
        self.shared.ready.notify_one();
    }

    /// How many calls this lane holds: the one it is running, and the ones
    /// waiting for it.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.shared.inbox().held()
    }

    /// Queue `job`. `limit` refuses a call past [`Self::depth`]. A stop does
    /// not count against the depth: it has to run.
    fn push(&self, job: Job, limit: bool) -> Result<(), Push> {
        let mut inbox = self.shared.inbox();
        if inbox.left {
            return Err(Push::Left(job));
        }
        if limit {
            if let Some(depth) = self.depth {
                if inbox.held() >= depth.get() {
                    return Err(Push::Full(depth.get()));
                }
            }
        }
        inbox.jobs.push_back(job);
        drop(inbox);
        self.shared.ready.notify_one();
        Ok(())
    }

    /// Run `job` on this lane and await its answer. The caller holds no
    /// thread while the job waits. A caller that has gone before the job
    /// starts is skipped: the job is not run.
    ///
    /// # Errors
    ///
    /// [`LaneFault::Ended`] when the lane has ended;
    /// [`LaneFault::Panicked`] when the job panicked;
    /// [`LaneFault::Full`] when the lane already holds its depth.
    pub async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, LaneFault> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let wrapped: Job = Box::new(move || {
            // The caller left while this waited its turn. Running it would
            // hash, or start a miner, for no one.
            if answer.is_closed() {
                return;
            }
            let outcome = catch_unwind(AssertUnwindSafe(job)).map_err(|_| LaneFault::Panicked);
            let _gone = answer.send(outcome);
        });
        if let Err(refused) = self.push(wrapped, true) {
            return Err(match refused {
                Push::Left(_) => LaneFault::Ended,
                Push::Full(depth) => LaneFault::Full { depth },
            });
        }
        answered.await.map_err(|_| LaneFault::Ended)?
    }

    /// Run `job` on this lane, not awaited. The lane's thread runs it after
    /// the job it is already in. A stop is not refused for depth. Once that
    /// thread has left, `job` runs here: a detached job is a stop, and
    /// dropping it would leave the miner running.
    pub fn detach(&self, job: impl FnOnce() + Send + 'static) {
        let wrapped: Job = Box::new(move || {
            if catch_unwind(AssertUnwindSafe(job)).is_err() {
                tracing::error!("a detached job on an RPC lane panicked");
            }
        });
        if let Err(Push::Left(job)) = self.push(wrapped, false) {
            job();
        }
    }
}

/// Why [`Lane::push`] did not queue a job.
enum Push {
    /// The thread has left. The job is handed back.
    Left(Job),
    /// The lane already holds this many calls.
    Full(u64),
}

/// One lane and the thread that serves it. Dropped, the lane is closed and
/// the thread is joined, in that order: joining while the lane is still
/// open waits forever, because the thread is blocked on the condvar.
struct LaneThread {
    lane: Lane,
    thread: DedicatedThread,
}

impl LaneThread {
    /// A lane on a dedicated thread named `name`. `depth` refuses a call
    /// that would pass it; `None` accepts every call.
    ///
    /// # Errors
    ///
    /// The name is refused, or the thread could not be spawned.
    fn spawn(name: &str, depth: Option<Depth>) -> std::io::Result<Self> {
        let name = ThreadName::new(name)
            .map_err(|refused| std::io::Error::new(std::io::ErrorKind::InvalidInput, refused))?;
        let shared = Arc::new(Shared {
            inbox: Mutex::new(Inbox {
                jobs: VecDeque::new(),
                running: false,
                closing: false,
                left: false,
            }),
            ready: Condvar::new(),
        });
        let serve = Arc::clone(&shared);
        let thread = spawn_dedicated(&name, move || serve.serve())?;
        Ok(Self {
            lane: Lane { shared, depth },
            thread,
        })
    }
}

impl Drop for LaneThread {
    fn drop(&mut self) {
        self.lane.close();
        if self.thread.join().is_err() {
            tracing::error!("an RPC lane's thread panicked");
        }
    }
}

/// The lanes' threads. Dropped with the last [`Lanes`]. Never dropped on a
/// lane's own thread: only [`Lanes`] holds it, and no job holds a [`Lanes`].
struct Threads {
    lanes: Vec<LaneThread>,
}

impl Drop for Threads {
    fn drop(&mut self) {
        // Each [`LaneThread`] closes its lane, then joins it.
        for lane in self.lanes.drain(..) {
            drop(lane);
        }
    }
}

/// The server's lanes. One set per server, shared by every listener.
#[derive(Clone)]
pub struct Lanes {
    /// The miner's start, stop and found-block wait: a stop joins workers
    /// that may be mid-hash, and on the floor device that can take as long
    /// as a hash at the miner's priority.
    pub mining: Lane,
    /// `pow`'s hash: it waits for a permit in `pow`'s class of the
    /// processor's budget, which a syncing chain's forms take first.
    pub pow: Lane,
    /// Held for its drop: the last copy closes the lanes and joins them.
    _threads: Arc<Threads>,
}

impl Lanes {
    /// Start the server's lanes.
    ///
    /// # Errors
    ///
    /// A lane's thread could not be spawned. A lane that did start is
    /// closed and joined before this returns.
    pub fn start() -> std::io::Result<Self> {
        let mining = LaneThread::spawn("rpc-mining", None)?;
        let pow = LaneThread::spawn("rpc-pow", Some(POW_LANE_DEPTH))?;
        let mining_lane = mining.lane.clone();
        let pow_lane = pow.lane.clone();
        Ok(Self {
            mining: mining_lane,
            pow: pow_lane,
            _threads: Arc::new(Threads {
                lanes: vec![mining, pow],
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    /// A job's answer comes back to its caller, and jobs run in the order
    /// sent.
    #[tokio::test]
    async fn a_lane_answers_each_job_in_order() {
        let lanes = Lanes::start().expect("the lanes");
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first = Arc::clone(&order);
        lanes
            .mining
            .detach(move || first.lock().expect("order").push(1));
        let second = Arc::clone(&order);
        let answer = lanes
            .mining
            .run(move || {
                second.lock().expect("order").push(2);
                7
            })
            .await;
        assert_eq!(answer, Ok(7));
        assert_eq!(*order.lock().expect("order"), vec![1, 2]);
    }

    /// A job that panics answers `Internal`, and the lane runs the next.
    #[tokio::test]
    async fn a_panicking_job_is_internal_and_the_lane_goes_on() {
        let lanes = Lanes::start().expect("the lanes");
        let panicked = lanes.pow.run(|| panic!("a job that panics")).await;
        assert_eq!(panicked, Err(LaneFault::Panicked));
        assert_eq!(lanes.pow.run(|| 3).await, Ok(3));
    }

    /// The lanes' last copy closes each lane after the jobs already sent.
    /// A [`Lane::run`] after that is [`LaneFault::Ended`] and does not
    /// run. A [`Lane::detach`] after that still runs: it is a stop.
    #[tokio::test]
    async fn the_last_copy_ends_the_lanes_after_what_was_sent() {
        let lanes = Lanes::start().expect("the lanes");
        let kept = lanes.mining.clone();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        lanes
            .mining
            .detach(move || flag.store(true, Ordering::SeqCst));
        drop(lanes);
        assert!(ran.load(Ordering::SeqCst), "a job sent before the end ran");
        let late = Arc::new(AtomicBool::new(false));
        let missed = Arc::clone(&late);
        let refused = kept
            .run(move || {
                missed.store(true, Ordering::SeqCst);
            })
            .await;
        assert_eq!(refused, Err(LaneFault::Ended));
        assert!(
            !late.load(Ordering::SeqCst),
            "a request after the end did not run"
        );
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        kept.detach(move || stop.store(true, Ordering::SeqCst));
        assert!(
            stopped.load(Ordering::SeqCst),
            "a stop detached after the thread left still ran"
        );
    }

    /// A job that is running when the lane closes can still detach its
    /// stop, and the thread runs that stop before it leaves.
    /// Red edit: leave the loop on `End` without draining a job queued
    /// by the one that was running.
    #[tokio::test]
    async fn a_running_job_can_detach_its_stop_after_the_lane_closes() {
        let lanes = Lanes::start().expect("the lanes");
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let lane = lanes.mining.clone();
        let detach_on = lane.clone();
        let entered_job = Arc::clone(&entered);
        let release_job = Arc::clone(&release);
        let stopped_job = Arc::clone(&stopped);
        let call = tokio::spawn(async move {
            lane.run(move || {
                entered_job.notify_one();
                {
                    let (lock, wake) = &*release_job;
                    let mut go = lock.lock().expect("release");
                    while !*go {
                        go = wake.wait(go).expect("release");
                    }
                }
                let flag = Arc::clone(&stopped_job);
                detach_on.detach(move || flag.store(true, Ordering::SeqCst));
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the job reached the lane");
        let lanes_for_drop = lanes;
        let joined = tokio::task::spawn_blocking(move || drop(lanes_for_drop));
        {
            let (lock, wake) = &*release;
            *lock.lock().expect("release") = true;
            wake.notify_one();
        }
        tokio::time::timeout(Duration::from_secs(5), joined)
            .await
            .expect("closing the lane joined its thread")
            .expect("the drop task");
        assert!(
            stopped.load(Ordering::SeqCst),
            "the stop the running job detached ran before the thread left"
        );
        call.await
            .expect("the job's task")
            .expect("the job answered");
    }

    /// A lane that fails to spawn after another has started joins the one
    /// that started. Red edit: drop the thread before closing its lane.
    #[test]
    fn a_lane_that_fails_to_start_joins_the_one_already_running() {
        let started = LaneThread::spawn("rpc-mining", None).expect("the first lane");
        let failed = LaneThread::spawn("rpc\0pow", None);
        assert!(failed.is_err(), "a name with an interior nul is refused");
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(started);
            let _sent = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("the lane that started was closed, then joined");
    }
}
