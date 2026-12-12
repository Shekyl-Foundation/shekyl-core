// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon's one processor budget (`OWNERSHIP_ROUND.md` `OW-R7`; first
//! the RandomX hasher budget of `DRS_X_STORE_FLIP.md` DX-Q2 item 6,
//! PR2-Q3).
//!
//! Work that keeps a core busy takes a permit from one [`Budget`] of
//! `available_parallelism` permits for as long as it runs, derived at run
//! time, never provisioned as a constant. Past the cores, such work goes no
//! faster: it adds latency, and memory for whatever each piece in flight
//! holds. Light-mode RandomX is the sharpest case: it is bound by cache and
//! memory bandwidth, and each hash holds a scratchpad, so more hashers than
//! cores thrash rather than hash (RD-F11), and on the floor device (rule
//! 176) the scratchpads are what the memory holds.
//!
//! Every RandomX hash and cache build holds a permit, and so does every
//! block's form, hashed or not: its signatures and proofs are the rest of
//! the work. The runtimes of fixed size stay outside, the transport's
//! clearnet handshake and the RPC: their thread count bounds them, and
//! their work must answer quickly (`OW-R7` item 3). A RandomX hash they ask
//! for takes a permit all the same.
//!
//! # Priority
//!
//! A free permit goes to the highest [`Class`] waiting, and a waiter is not
//! granted one while a higher class waits. Highest first:
//!
//! 1. [`Class::Chain`] — forming blocks on the chain or a span this node
//!    asked for, hashed or proved by chain sync, and a switch's blocks;
//! 2. [`Class::HeaderPow`] — chain sync's header proof-of-work;
//! 3. [`Class::Unsolicited`] — blocks a peer announced unasked;
//! 4. [`Class::CalcPow`] — the RPC's `pow`;
//! 5. [`Class::Evidence`] — chain sync's past-cap evidence check
//!    (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q2 step 3);
//! 6. [`Class::Miner`] — the built-in miner.
//!
//! `Evidence` sits above the miner on purpose. A class below it would never
//! be granted on a mining node, because miner workers wait whenever fewer
//! than two permits are free, and a mining node is the one most likely to
//! be mining on an attacker's chain. Above it, the miner yields at most one
//! permit while a check runs.
//!
//! **The miner never holds a permit a higher class waits for, and it never
//! takes the last free permit.** One hash at nice 19 can occupy a core for
//! about a minute of wall time, so a chain form must not wait that hash
//! out. The miner takes one permit per hash only while at least one other
//! permit stays free, and gives it back after. A higher class that starts
//! waiting during a hash is granted a free permit at once when one remains,
//! and the permit that hash frees otherwise. No miner worker is granted
//! another while a higher class waits. On a one-permit budget the miner
//! never hashes. The miner's threads keep nice 19, but priority is by
//! permit: nice does not arbitrate the cache and memory bandwidth
//! light-mode RandomX is bound by.
//!
//! A grant that leaves a permit free wakes the waiters. Taking a permit
//! drops the grantee's waiting count, and that drop is what can make a
//! lower class grantable. Without the wake, the lower class can go back to
//! sleep on the higher class's count and stay there while a permit sits
//! idle.
//!
//! # One permit per thread
//!
//! A thread that holds a permit never asks for another, nor for work that
//! waits on one (`OWNERSHIP_ROUND.md` `OW-R7`). On a one-permit budget that
//! wait is for the caller's own permit; on a larger one, a few such threads
//! hold every permit and wait on each other. Either way nothing moves.
//!
//! A [`Permit`] belongs to the thread that took it: it is not `Send`, so
//! the budget can count what each thread holds. A thread that holds one and
//! asks for another is refused with a panic, before it waits. Every
//! shipped build aborts on panic, and that is the intent: an abort is seen
//! and restarted, and a hang is neither. [`assert_none_held`] is the same
//! check for a caller about to wait on work that takes a permit, such as a
//! hasher job whose cache is still to be built.
//!
//! ```compile_fail
//! fn needs_send<T: Send>() {}
//! needs_send::<shekyl_processor_budget::Permit>();
//! ```
#![deny(unsafe_code)]

use std::cell::Cell;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

#[cfg(any(test, feature = "test-support"))]
pub mod testing;

thread_local! {
    /// Permits this thread holds, from every budget (module docs, *One
    /// permit per thread*).
    static HELD_HERE: Cell<usize> = const { Cell::new(0) };
}

/// Whether the calling thread holds a permit, from any budget.
#[must_use]
pub fn held_on_this_thread() -> bool {
    HELD_HERE.with(Cell::get) > 0
}

/// Refuse a caller that holds a permit and is about to wait on `asking`:
/// another permit, or work that takes one (module docs, *One permit per
/// thread*).
///
/// # Panics
///
/// When the calling thread holds a permit.
#[track_caller]
pub fn assert_none_held(asking: &str) {
    let held = HELD_HERE.with(Cell::get);
    assert!(
        held == 0,
        "a thread holding {held} processor permit(s) asked for {asking}, which may wait on a \
         permit only it can free (OW-R7)"
    );
}

fn count_taken() {
    HELD_HERE.with(|held| held.set(held.get() + 1));
}

fn count_given_back() {
    HELD_HERE.with(|held| held.set(held.get().saturating_sub(1)));
}

/// Who is hashing, highest priority first (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Forming a block on the chain or in a span this node requested,
    /// hashed or proved by chain sync, and a switch's blocks.
    Chain,
    /// Chain sync's header proof-of-work.
    HeaderPow,
    /// Forming a block a peer announced unasked.
    Unsolicited,
    /// The RPC's `pow`.
    CalcPow,
    /// Chain sync's past-cap evidence check (module docs).
    Evidence,
    /// The built-in miner.
    Miner,
}

impl Class {
    /// Every class, highest first.
    pub const ALL: [Self; 6] = [
        Self::Chain,
        Self::HeaderPow,
        Self::Unsolicited,
        Self::CalcPow,
        Self::Evidence,
        Self::Miner,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    /// How many permits must be free before this class may take one.
    ///
    /// Every class takes exactly one. The miner requires two free, so the
    /// last permit stays for a higher class (module docs).
    const fn free_needed(self) -> usize {
        match self {
            Self::Chain | Self::HeaderPow | Self::Unsolicited | Self::CalcPow | Self::Evidence => 1,
            Self::Miner => 2,
        }
    }
}

#[derive(Debug)]
struct State {
    free: usize,
    /// Threads waiting for a permit, per class.
    waiting: [usize; Class::ALL.len()],
    /// Permits held, per class.
    held: [usize; Class::ALL.len()],
}

impl State {
    /// Whether `class` may take a permit now: enough are free
    /// ([`Class::free_needed`]) and no higher class waits.
    fn grantable(&self, class: Class) -> bool {
        self.free >= class.free_needed() && self.waiting[..class.index()].iter().all(|&n| n == 0)
    }
}

#[derive(Debug)]
struct Inner {
    permits: usize,
    state: Mutex<State>,
    changed: Condvar,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The budget (module docs). Cheap to clone: every clone is the same
/// permits.
#[derive(Clone, Debug)]
pub struct Budget(Arc<Inner>);

impl Budget {
    /// A budget of `permits`.
    #[must_use]
    pub fn new(permits: NonZeroUsize) -> Self {
        Self(Arc::new(Inner {
            permits: permits.get(),
            state: Mutex::new(State {
                free: permits.get(),
                waiting: [0; Class::ALL.len()],
                held: [0; Class::ALL.len()],
            }),
            changed: Condvar::new(),
        }))
    }

    /// A budget of this host's parallelism, one when the platform will not
    /// say: read at run time (rule 176).
    #[must_use]
    pub fn of_host() -> Self {
        Self::new(std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN))
    }

    /// The permits there are.
    #[must_use]
    pub fn permits(&self) -> usize {
        self.0.permits
    }

    /// Take a permit for `class`, waiting until one is grantable. Blocking:
    /// call it from a thread that may block.
    ///
    /// # Panics
    ///
    /// When the calling thread already holds a permit (module docs, *One
    /// permit per thread*).
    #[must_use]
    #[track_caller]
    pub fn acquire(&self, class: Class) -> Permit {
        assert_none_held("another permit");
        let mut state = self.0.lock();
        state.waiting[class.index()] += 1;
        while !state.grantable(class) {
            state = self
                .0
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        self.grant(class, state)
    }

    /// Take a permit for `class`, or `None` once `stop` is set.
    ///
    /// The waiting count is dropped before `None`, and the waiters are
    /// woken: a stopped higher class must not keep a lower one asleep.
    /// `stop` is read under the budget lock, so a stop that lands before
    /// the wait begins is seen. Pair it with [`wake`](Self::wake) from the
    /// thread that sets `stop`, or this call stays in the condvar.
    ///
    /// # Panics
    ///
    /// When the calling thread already holds a permit (module docs, *One
    /// permit per thread*).
    #[must_use]
    #[track_caller]
    pub fn acquire_unless(&self, class: Class, stop: &AtomicBool) -> Option<Permit> {
        self.acquire_until(class, &[stop])
    }

    /// [`acquire_unless`](Self::acquire_unless) that gives up once either
    /// flag is set: a caller's stop and a second end of its own, such as a
    /// cancel. One wait serves both, with the same guarantees for each:
    /// read under the budget lock, and paired with [`wake`](Self::wake)
    /// from the thread that sets it.
    ///
    /// # Panics
    ///
    /// When the calling thread already holds a permit (module docs, *One
    /// permit per thread*).
    #[must_use]
    #[track_caller]
    pub fn acquire_unless_either(
        &self,
        class: Class,
        stop: &AtomicBool,
        or: &AtomicBool,
    ) -> Option<Permit> {
        self.acquire_until(class, &[stop, or])
    }

    /// The one permit wait: `None` once any of `stops` is set.
    #[track_caller]
    fn acquire_until(&self, class: Class, stops: &[&AtomicBool]) -> Option<Permit> {
        assert_none_held("another permit");
        let mut state = self.0.lock();
        state.waiting[class.index()] += 1;
        loop {
            if stops.iter().any(|stop| stop.load(Ordering::Acquire)) {
                state.waiting[class.index()] -= 1;
                drop(state);
                // A dropped waiting count can make a lower class grantable.
                self.0.changed.notify_all();
                return None;
            }
            if state.grantable(class) {
                return Some(self.grant(class, state));
            }
            #[cfg(test)]
            tests::pause_before_wait();
            state = self
                .0
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// A permit for `class` if one is grantable now. Taking a permit never
    /// makes a waiter newly grantable, so this does not wake anyone.
    ///
    /// # Panics
    ///
    /// When the calling thread already holds a permit (module docs, *One
    /// permit per thread*).
    #[must_use]
    #[track_caller]
    pub fn try_acquire(&self, class: Class) -> Option<Permit> {
        assert_none_held("another permit");
        let mut state = self.0.lock();
        if !state.grantable(class) {
            return None;
        }
        state.free -= 1;
        state.held[class.index()] += 1;
        drop(state);
        Some(Permit::taken(Arc::clone(&self.0), class))
    }

    /// Wake every waiter so it re-checks [`acquire_unless`](Self::acquire_unless)'s
    /// stop flag, or a permit a grant left free.
    ///
    /// The budget lock is taken first. A waiter holds it from its stop
    /// check until the wait releases it, so a wake cannot land between the
    /// two: the waiter either sees the flag set, or is already waiting when
    /// the notify comes.
    pub fn wake(&self) {
        drop(self.0.lock());
        self.0.changed.notify_all();
    }

    /// `class` is waiting and grantable. One permit, then a wake when one
    /// remains: dropping this class's waiting count is what lets a lower
    /// class through.
    fn grant(&self, class: Class, mut state: MutexGuard<'_, State>) -> Permit {
        state.waiting[class.index()] -= 1;
        state.free -= 1;
        state.held[class.index()] += 1;
        let spare = state.free > 0;
        drop(state);
        if spare {
            self.0.changed.notify_all();
        }
        Permit::taken(Arc::clone(&self.0), class)
    }

    /// Permits `class` holds now.
    #[must_use]
    pub fn held(&self, class: Class) -> usize {
        self.0.lock().held[class.index()]
    }

    /// Threads of `class` waiting now.
    #[must_use]
    pub fn waiting(&self, class: Class) -> usize {
        self.0.lock().waiting[class.index()]
    }
}

/// One permit. Given back when dropped.
///
/// Not `Send`: it is counted on the thread that took it, and given back
/// there (module docs, *One permit per thread*).
#[derive(Debug)]
pub struct Permit {
    budget: Arc<Inner>,
    class: Class,
    on_this_thread: PhantomData<*const ()>,
}

impl Permit {
    fn taken(budget: Arc<Inner>, class: Class) -> Self {
        count_taken();
        Self {
            budget,
            class,
            on_this_thread: PhantomData,
        }
    }

    /// The class it was granted to.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        count_given_back();
        let mut state = self.budget.lock();
        state.free += 1;
        state.held[self.class.index()] -= 1;
        drop(state);
        // Every waiter re-checks: the highest class waiting takes it.
        self.budget.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::HeldElsewhere as Held;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    fn one() -> Budget {
        Budget::new(NonZeroUsize::MIN)
    }

    /// Spin until `f` holds, failing after a generous wait.
    fn until(f: impl Fn() -> bool) {
        let started = Instant::now();
        while !f() {
            assert!(started.elapsed() < Duration::from_secs(10), "timed out");
            std::thread::yield_now();
        }
    }

    #[test]
    fn the_permits_are_the_budget_and_come_back_when_dropped() {
        // Three, so the miner can take one beside the chain and still leave
        // the last permit free.
        let budget = Budget::new(NonZeroUsize::new(3).expect("three"));
        let a = Held::acquire(&budget, Class::Chain);
        let b = Held::acquire(&budget, Class::Miner);
        assert!(
            Held::try_acquire(&budget, Class::Miner).is_none(),
            "the miner leaves the last permit"
        );
        let spare = Held::try_acquire(&budget, Class::Chain).expect("the last is for the chain");
        assert!(
            Held::try_acquire(&budget, Class::Chain).is_none(),
            "all three are held"
        );
        assert_eq!(
            (budget.held(Class::Chain), budget.held(Class::Miner)),
            (2, 1)
        );
        drop(b);
        let c = Held::try_acquire(&budget, Class::Chain).expect("one came back");
        drop((a, spare, c));
        assert_eq!(budget.held(Class::Chain), 0);
    }

    /// A freed permit goes to the highest class waiting, whatever order
    /// they began waiting in.
    #[test]
    fn a_freed_permit_goes_to_the_highest_class_waiting() {
        let budget = one();
        let held = budget.acquire(Class::Chain);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();
        // The miner is absent: a one-permit budget never grants it. Its
        // place in the order is `the_miner_waits_behind_every_higher_class`.
        for class in [
            Class::Evidence,
            Class::CalcPow,
            Class::Unsolicited,
            Class::HeaderPow,
        ] {
            let (waiter, order) = (budget.clone(), Arc::clone(&order));
            threads.push(std::thread::spawn(move || {
                let permit = waiter.acquire(class);
                order.lock().expect("order").push(class);
                drop(permit);
            }));
            until(|| budget.waiting(class) == 1);
        }
        drop(held);
        for thread in threads {
            thread.join().expect("joins");
        }
        assert_eq!(
            *order.lock().expect("order"),
            vec![
                Class::HeaderPow,
                Class::Unsolicited,
                Class::CalcPow,
                Class::Evidence
            ]
        );
    }

    /// The miner waits first and is granted last: every higher class that
    /// came after it goes ahead, and it is granted only once two permits
    /// are free.
    #[test]
    fn the_miner_waits_behind_every_higher_class() {
        let budget = Budget::new(NonZeroUsize::new(2).expect("two"));
        let first = Held::acquire(&budget, Class::Chain);
        let second = Held::acquire(&budget, Class::Chain);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();
        for class in [
            Class::Miner,
            Class::Evidence,
            Class::CalcPow,
            Class::Unsolicited,
            Class::HeaderPow,
        ] {
            let (waiter, order) = (budget.clone(), Arc::clone(&order));
            threads.push(std::thread::spawn(move || {
                let permit = waiter.acquire(class);
                order.lock().expect("order").push(class);
                drop(permit);
            }));
            until(|| budget.waiting(class) == 1);
        }
        let miner = threads.remove(0);
        drop(second);
        for thread in threads {
            thread.join().expect("joins");
        }
        assert_eq!(
            *order.lock().expect("order"),
            vec![
                Class::HeaderPow,
                Class::Unsolicited,
                Class::CalcPow,
                Class::Evidence
            ],
            "the higher classes, highest first; the miner still waits"
        );
        assert_eq!(budget.waiting(Class::Miner), 1);
        drop(first);
        miner.join().expect("joins");
        assert_eq!(order.lock().expect("order").last(), Some(&Class::Miner));
    }

    thread_local! {
        /// Set on a waiter's thread: before its next condvar wait, it says
        /// so and sleeps, holding the budget lock, for this long.
        static PAUSE: std::cell::RefCell<Option<(Duration, Arc<AtomicBool>)>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The hook the permit wait calls between its stop check and
    /// its wait, on a thread that set [`PAUSE`]. Once.
    pub(super) fn pause_before_wait() {
        if let Some((pause, paused)) = PAUSE.with(|cell| cell.borrow_mut().take()) {
            paused.store(true, Ordering::Release);
            std::thread::sleep(pause);
        }
    }

    /// A stop set while the waiter is between its stop check and its wait
    /// is still seen: `wake` takes the budget lock, so it cannot notify in
    /// that gap. The waiter is held in the gap on purpose; without the
    /// lock, the notify lands there, is lost, and the waiter sleeps on a
    /// full budget for good.
    #[test]
    fn a_wake_cannot_land_between_a_waiters_stop_check_and_its_wait() {
        let budget = one();
        let held = budget.acquire(Class::Chain);
        let stop = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        {
            let (budget, stop, paused) = (budget.clone(), Arc::clone(&stop), Arc::clone(&paused));
            std::thread::spawn(move || {
                PAUSE.with(|cell| *cell.borrow_mut() = Some((Duration::from_millis(300), paused)));
                let _sent = done_tx.send(budget.acquire_unless(Class::Miner, &stop).is_none());
            });
        }
        until(|| paused.load(Ordering::Acquire));
        stop.store(true, Ordering::Release);
        budget.wake();
        let stopped = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the waiter saw the stop: the wake was not lost");
        assert!(stopped);
        drop(held);
    }

    /// A wait on two flags ends on the second as on the first: a warm
    /// loan's cancel ends its permit wait while the permit is still held
    /// elsewhere.
    #[test]
    fn a_wait_on_two_flags_ends_when_the_second_is_set() {
        let budget = one();
        let held = budget.acquire(Class::Chain);
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        {
            let (budget, stop, cancel) = (budget.clone(), Arc::clone(&stop), Arc::clone(&cancel));
            std::thread::spawn(move || {
                let permit = budget.acquire_unless_either(Class::CalcPow, &stop, &cancel);
                let _sent = done_tx.send(permit.is_none());
            });
        }
        until(|| budget.waiting(Class::CalcPow) == 1);
        cancel.store(true, Ordering::Release);
        budget.wake();
        let ended = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the cancel ended the wait with the permit still held");
        assert!(ended);
        assert_eq!(
            budget.waiting(Class::CalcPow),
            0,
            "its waiting count is gone"
        );
        assert!(!stop.load(Ordering::Acquire));
        drop(held);
    }

    /// The miner is the lowest class, and it still leaves the last permit.
    #[test]
    fn the_miner_leaves_the_last_permit_and_yields_to_a_higher_class() {
        let budget = Budget::new(NonZeroUsize::new(2).expect("two"));
        let chain = Held::acquire(&budget, Class::Chain);
        assert!(
            Held::try_acquire(&budget, Class::Miner).is_none(),
            "one free is not enough for the miner"
        );
        drop(chain);
        let miner =
            Held::try_acquire(&budget, Class::Miner).expect("two free: the miner takes one");
        assert!(
            Held::try_acquire(&budget, Class::Miner).is_none(),
            "the second miner would take the last"
        );
        let form =
            Held::try_acquire(&budget, Class::Chain).expect("the last permit is the chain's");
        drop((miner, form));
        assert!(
            budget.try_acquire(Class::Miner).is_some(),
            "both permits are free again"
        );
    }

    /// A chain form never waits out a miner hash: the miner cannot hold
    /// every permit, so one stays grantable to the chain.
    #[test]
    fn a_chain_form_does_not_wait_out_a_miner_hash() {
        const HASH: Duration = Duration::from_millis(250);
        let budget = Budget::new(NonZeroUsize::new(2).expect("two"));
        let stop = Arc::new(AtomicBool::new(false));
        let miners: Vec<_> = (0..2)
            .map(|_| {
                let budget = budget.clone();
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        let Some(permit) = budget.acquire_unless(Class::Miner, &stop) else {
                            break;
                        };
                        std::thread::sleep(HASH);
                        drop(permit);
                    }
                })
            })
            .collect();
        until(|| budget.held(Class::Miner) == 1);
        let started = Instant::now();
        let permit = budget.acquire(Class::Chain);
        let waited = started.elapsed();
        assert!(
            waited < HASH,
            "the spare permit is granted without waiting out a hash: {waited:?}"
        );
        assert_eq!(
            budget.held(Class::Miner),
            1,
            "the miner still holds the other"
        );
        drop(permit);
        stop.store(true, Ordering::Release);
        budget.wake();
        for miner in miners {
            miner.join().expect("joins");
        }
    }

    /// A grant that leaves a permit free wakes a lower class that went back
    /// to sleep because the higher one was still waiting. The interleaving
    /// is the scheduler's, so the trial repeats until it has been seen or
    /// the wait says the wake is missing.
    #[test]
    fn a_grant_that_leaves_a_permit_wakes_the_lower_class() {
        let budget = Budget::new(NonZeroUsize::new(2).expect("two"));
        for _ in 0..40 {
            let held_a = Held::acquire(&budget, Class::Chain);
            let held_b = Held::acquire(&budget, Class::Chain);
            let lower_done = Arc::new(AtomicBool::new(false));
            let higher = {
                let budget = budget.clone();
                let lower_done = Arc::clone(&lower_done);
                std::thread::spawn(move || {
                    let permit = budget.acquire(Class::HeaderPow);
                    // Stay holding it until the lower class is granted. If
                    // the grant left a permit and did not wake, this wait is
                    // the failure: the lower class can only proceed by the
                    // wake, because this permit is not dropped first.
                    let started = Instant::now();
                    while !lower_done.load(Ordering::Acquire) {
                        assert!(
                            started.elapsed() < Duration::from_millis(500),
                            "the lower class slept through a free permit"
                        );
                        std::thread::yield_now();
                    }
                    drop(permit);
                })
            };
            let lower = {
                let budget = budget.clone();
                let lower_done = Arc::clone(&lower_done);
                std::thread::spawn(move || {
                    let permit = budget.acquire(Class::CalcPow);
                    lower_done.store(true, Ordering::Release);
                    drop(permit);
                })
            };
            until(|| budget.waiting(Class::HeaderPow) == 1 && budget.waiting(Class::CalcPow) == 1);
            drop((held_a, held_b));
            let started = Instant::now();
            while !lower_done.load(Ordering::Acquire) {
                assert!(
                    started.elapsed() < Duration::from_millis(500),
                    "the lower class slept through a free permit"
                );
                std::thread::yield_now();
            }
            higher.join().expect("joins");
            lower.join().expect("joins");
        }
    }

    /// On a mining node an evidence check still runs: with two permits and
    /// a miner holding one, the check is granted the other, and no second
    /// miner hash starts while it holds it. A class below the miner would
    /// wait here for as long as the miner kept mining.
    #[test]
    fn an_evidence_check_runs_beside_a_miner_and_the_miner_yields() {
        let budget = Budget::new(NonZeroUsize::new(2).expect("two"));
        let miner =
            Held::try_acquire(&budget, Class::Miner).expect("two free: the miner takes one");
        let evidence = Held::try_acquire(&budget, Class::Evidence)
            .expect("the evidence check is granted the other permit");
        assert!(
            Held::try_acquire(&budget, Class::Miner).is_none(),
            "the miner yields: no second hash while the check holds a permit"
        );
        drop(miner);
        // The freed permit goes to a second evidence check.
        let second = Held::acquire(&budget, Class::Evidence);
        assert_eq!(budget.held(Class::Evidence), 2);
        assert!(Held::try_acquire(&budget, Class::Miner).is_none());
        drop((evidence, second));
        assert!(budget.try_acquire(Class::Miner).is_some());
    }

    #[test]
    fn stopping_unblocks_a_waiter_and_drops_its_waiting_count() {
        let budget = one();
        let held = budget.acquire(Class::Chain);
        let stop = Arc::new(AtomicBool::new(false));
        let waiting = {
            let budget = budget.clone();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || budget.acquire_unless(Class::HeaderPow, &stop).is_none())
        };
        until(|| budget.waiting(Class::HeaderPow) == 1);
        stop.store(true, Ordering::Release);
        budget.wake();
        assert!(waiting.join().expect("joins"), "the stop ended the wait");
        assert_eq!(budget.waiting(Class::HeaderPow), 0);
        drop(held);
        assert!(budget.try_acquire(Class::CalcPow).is_some());
    }

    /// A permit is counted on the thread that took it, and only there.
    #[test]
    fn a_permit_is_counted_on_the_thread_that_took_it() {
        let budget = Budget::new(NonZeroUsize::new(2).expect("two"));
        assert!(!held_on_this_thread());
        let permit = budget.acquire(Class::Chain);
        assert!(held_on_this_thread());
        let elsewhere = std::thread::spawn(held_on_this_thread);
        assert!(
            !elsewhere.join().expect("joins"),
            "another thread holds none"
        );
        drop(permit);
        assert!(!held_on_this_thread());
    }

    /// The planted nested acquire: a thread holding the only permit asks
    /// for another. Without the check it waits for its own permit for
    /// good; with it, the ask panics before it waits, and the permit is
    /// given back as the thread unwinds.
    #[test]
    fn a_thread_holding_a_permit_cannot_ask_for_another() {
        let budget = one();
        let nested = {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let _held = budget.acquire(Class::Chain);
                let _second = budget.acquire(Class::Chain);
            })
        };
        let panic = nested.join().expect_err("the nested acquire is refused");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(message.contains("asked for another permit"), "{message}");
        assert_eq!(budget.held(Class::Chain), 0, "the permit came back");
        assert_eq!(budget.waiting(Class::Chain), 0, "it never waited");
    }

    /// Every way to ask is refused the same way, a permit from another
    /// budget included: the count is the thread's, not the budget's.
    #[test]
    fn every_ask_is_refused_while_a_permit_is_held() {
        let budget = Budget::new(NonZeroUsize::new(4).expect("four"));
        let other = one();
        let stop = AtomicBool::new(false);
        let asks: [&(dyn Fn() + Sync); 5] = [
            &|| drop(budget.try_acquire(Class::Chain)),
            &|| drop(budget.acquire_unless(Class::Chain, &stop)),
            &|| drop(budget.acquire_unless_either(Class::Chain, &stop, &stop)),
            &|| drop(other.try_acquire(Class::Chain)),
            &|| assert_none_held("a hasher job"),
        ];
        for ask in asks {
            let refused = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let _held = budget.acquire(Class::Chain);
                        ask();
                    })
                    .join()
                    .is_err()
            });
            assert!(refused);
        }
        assert_eq!(budget.held(Class::Chain), 0);
        assert_eq!(other.held(Class::Chain), 0);
    }
}
