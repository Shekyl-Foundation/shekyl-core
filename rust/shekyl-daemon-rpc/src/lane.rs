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
//! A lane runs its jobs one at a time, in the order sent. A lane whose
//! thread has gone answers [`FactsFault::NotReady`]; a job that panicked
//! answers [`FactsFault::Internal`].
//!
//! Each lane's thread is a dedicated thread in the process's ledger (D5).
//! [`Lanes`] owns them: when its last copy goes, each lane is told to end
//! after the jobs already sent, and its thread is joined, as the runtime's
//! blocking tasks were waited for when the runtime was dropped. A job sent
//! after that is dropped unrun.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc};

use shekyl_thread_ledger::{spawn_dedicated, DedicatedThread, ThreadName};

use crate::chain_facts::FactsFault;

/// One job on a lane.
type Job = Box<dyn FnOnce() + Send>;

/// What a lane's thread reads.
enum Sent {
    /// Run this.
    Job(Job),
    /// End once the jobs sent before this have run.
    End,
}

/// A thread that runs one kind of waiting call, one at a time. A copy is
/// a way to send it jobs; [`Lanes`] owns the thread.
#[derive(Clone)]
pub struct Lane {
    jobs: mpsc::Sender<Sent>,
}

impl Lane {
    /// A lane on a dedicated thread named `name`, and that thread.
    fn spawn(name: &str) -> std::io::Result<(Self, DedicatedThread)> {
        let name = ThreadName::new(name)
            .map_err(|refused| std::io::Error::new(std::io::ErrorKind::InvalidInput, refused))?;
        let (jobs, queue) = mpsc::channel::<Sent>();
        let thread = spawn_dedicated(&name, move || {
            while let Ok(Sent::Job(job)) = queue.recv() {
                job();
            }
        })?;
        Ok((Self { jobs }, thread))
    }

    /// Run `job` on this lane and await its answer. The caller holds no
    /// thread while the job waits.
    ///
    /// # Errors
    ///
    /// [`FactsFault::NotReady`] when the lane has ended;
    /// [`FactsFault::Internal`] when the job panicked.
    pub async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, FactsFault> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let wrapped: Job = Box::new(move || {
            let outcome = catch_unwind(AssertUnwindSafe(job)).map_err(|_| FactsFault::Internal);
            let _gone = answer.send(outcome);
        });
        self.jobs
            .send(Sent::Job(wrapped))
            .map_err(|_| FactsFault::NotReady)?;
        answered.await.map_err(|_| FactsFault::NotReady)?
    }

    /// Run `job` on this lane, not awaited: no one is told when it ends.
    /// A lane that has ended drops it unrun.
    pub fn detach(&self, job: impl FnOnce() + Send + 'static) {
        let wrapped: Job = Box::new(move || {
            if catch_unwind(AssertUnwindSafe(job)).is_err() {
                tracing::error!("a detached job on an RPC lane panicked");
            }
        });
        if self.jobs.send(Sent::Job(wrapped)).is_err() {
            tracing::error!("an RPC lane has ended; a detached job was not run");
        }
    }
}

/// The lanes' threads. Dropped, each lane is told to end and its thread
/// is joined. Never dropped on a lane's own thread: only [`Lanes`] holds
/// it, and no job holds a [`Lanes`].
struct Threads {
    ends: Vec<Lane>,
    threads: Vec<DedicatedThread>,
}

impl Drop for Threads {
    fn drop(&mut self) {
        for lane in &self.ends {
            let _ended = lane.jobs.send(Sent::End);
        }
        // Each thread runs what was sent before its end, then returns.
        for mut thread in self.threads.drain(..) {
            if thread.join().is_err() {
                tracing::error!("an RPC lane's thread panicked");
            }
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
    /// Held for its drop: the last copy ends the lanes and joins them.
    _threads: Arc<Threads>,
}

impl Lanes {
    /// Start the server's lanes.
    ///
    /// # Errors
    ///
    /// A lane's thread could not be spawned.
    pub fn start() -> std::io::Result<Self> {
        let (mining, mining_thread) = Lane::spawn("rpc-mining")?;
        let (pow, pow_thread) = Lane::spawn("rpc-pow")?;
        Ok(Self {
            _threads: Arc::new(Threads {
                ends: vec![mining.clone(), pow.clone()],
                threads: vec![mining_thread, pow_thread],
            }),
            mining,
            pow,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let panicked: Result<(), FactsFault> = lanes.pow.run(|| panic!("a job that panics")).await;
        assert_eq!(panicked, Err(FactsFault::Internal));
        assert_eq!(lanes.pow.run(|| 3).await, Ok(3));
    }

    /// The lanes' last copy going ends each lane after the jobs already
    /// sent, while a copy of a lane is still held, and a job sent after
    /// that is not run.
    #[test]
    fn the_last_copy_ends_the_lanes_after_what_was_sent() {
        let lanes = Lanes::start().expect("the lanes");
        let kept = lanes.mining.clone();
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        lanes
            .mining
            .detach(move || flag.store(true, std::sync::atomic::Ordering::SeqCst));
        drop(lanes);
        assert!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            "a job sent before the end ran"
        );
        let after = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late = Arc::clone(&after);
        kept.detach(move || late.store(true, std::sync::atomic::Ordering::SeqCst));
        assert!(!after.load(std::sync::atomic::Ordering::SeqCst));
    }
}
