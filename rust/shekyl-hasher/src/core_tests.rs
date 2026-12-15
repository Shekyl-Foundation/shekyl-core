// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The core's decisions, without caches: table tests named as properties,
//! and a property test over random event sequences.

use std::collections::BTreeSet;

use proptest::prelude::*;
use shekyl_pow_randomx::Seedhash;
use shekyl_processor_budget::Class;

use super::{Core, Decision, EntryState, LeaseId, Ticket, WarmRefused};
use crate::{Ranked, CAP};

fn s(n: u8) -> Seedhash {
    Seedhash::from_bytes([n; 32])
}

fn list(window: &[u8], third: Option<(u8, Class)>) -> Ranked {
    Ranked::new(
        s(window[0]),
        window.get(1).copied().map(s),
        third.map(|(seed, class)| (s(seed), class)),
    )
    .expect("distinct seeds")
}

/// The shell's drops, driven by hand: report every retiring cache dropped,
/// and what that frees in turn.
fn retire_all(core: &mut Core) -> Vec<Decision> {
    let mut out = Vec::new();
    while let Some(seed) = core
        .entries
        .iter()
        .find(|entry| entry.state == EntryState::Retiring)
        .map(|entry| entry.seed)
    {
        out.extend(core.retired(seed));
    }
    out
}

/// The builder, driven by hand: drop what is retiring, then claim, begin
/// and finish every build the core queues, in its order.
fn build_all(core: &mut Core) -> Vec<Decision> {
    let mut out = retire_all(core);
    for _ in 0..=4 * CAP {
        let Some(claimed) = core.claim() else {
            return out;
        };
        assert!(core.begin(claimed), "an uncontested claim begins");
        out.extend(core.built(claimed.0));
        out.extend(retire_all(core));
    }
    panic!("more builds than places: the core keeps rebuilding what it frees");
}

fn entries(core: &Core) -> BTreeSet<[u8; 32]> {
    core.entries.iter().map(|e| *e.seed.as_bytes()).collect()
}

fn seeds(of: &[u8]) -> BTreeSet<[u8; 32]> {
    of.iter().map(|n| *s(*n).as_bytes()).collect()
}

fn freed(out: &[Decision]) -> Vec<Seedhash> {
    out.iter()
        .filter_map(|d| match d {
            Decision::Free { seed } => Some(*seed),
            _ => None,
        })
        .collect()
}

fn request(core: &mut Core, seed: u8, class: Class) -> Ticket {
    core.request(s(seed), class).expect("open").0
}

/// Request, build what it needs, and take the grant.
fn granted(core: &mut Core, seed: u8, class: Class) -> LeaseId {
    let ticket = request(core, seed, class);
    build_all(core);
    core.take_grant(ticket).expect("granted once built")
}

#[test]
fn three_places_with_jobs_in_flight_and_a_fourth_job_waits() {
    let mut core = Core::default();
    core.rank(list(&[1], None));
    let a = granted(&mut core, 1, Class::Chain);
    let x = granted(&mut core, 10, Class::HeaderPow);
    let y = granted(&mut core, 11, Class::HeaderPow);
    assert_eq!(core.entries.len(), CAP);
    let z = request(&mut core, 12, Class::Chain);
    build_all(&mut core);
    assert_eq!(core.take_grant(z), None, "a fourth seed waits for a place");
    assert_eq!(core.queue.fifo.front().map(|waiter| waiter.ticket), Some(z));
    core.returned(x);
    build_all(&mut core);
    assert!(
        core.take_grant(z).is_some(),
        "the returned place goes to it"
    );
    assert!(core.entries.len() <= CAP);
    assert_ne!(a, y);
}

/// HA-R8: an evidence check waits for one job's remainder, not the stream
/// of header proofs behind it.
#[test]
fn evidence_waits_behind_exactly_one_header_proof_job_not_the_stream_behind_it() {
    let mut core = Core::default();
    core.rank(list(&[1, 2], None));
    build_all(&mut core);
    let first = granted(&mut core, 10, Class::HeaderPow);
    let evidence = request(&mut core, 20, Class::Evidence);
    let stream: Vec<Ticket> = (0..5)
        .map(|_| request(&mut core, 10, Class::HeaderPow))
        .collect();
    build_all(&mut core);
    assert_eq!(core.take_grant(evidence), None);
    for ticket in &stream {
        assert_eq!(
            core.take_grant(*ticket),
            None,
            "a resident seed does not pass a waiter"
        );
    }
    core.returned(first);
    build_all(&mut core);
    assert!(core.take_grant(evidence).is_some(), "evidence is next");
    for ticket in &stream {
        assert_eq!(core.take_grant(*ticket), None, "the stream waits behind it");
    }
}

/// HA-R7: outside jobs share the places the window leaves; neither frees a
/// window seed.
#[test]
fn two_outside_jobs_while_the_window_names_two_seeds_free_no_window_seed() {
    let mut core = Core::default();
    core.rank(list(&[1, 2], None));
    build_all(&mut core);
    let x = core.request(s(10), Class::Evidence).expect("open");
    let y = core.request(s(11), Class::HeaderPow).expect("open");
    let mut out = x.1;
    out.extend(y.1);
    out.extend(build_all(&mut core));
    assert!(freed(&out).is_empty(), "no window seed freed: {out:?}");
    assert!(core.take_grant(x.0).is_some());
    assert_eq!(
        core.take_grant(y.0),
        None,
        "one outside place: the second waits"
    );
    assert_eq!(entries(&core), seeds(&[1, 2, 10]));
}

/// The list grows while outside leases hold every place. The window seed
/// waits for the first lease back, and meanwhile no outside job takes or
/// joins a place, even on a seed that is resident: a stream of joins would
/// hold the place the window waits for.
#[test]
fn a_list_that_grows_while_outside_leases_are_out_holds_the_place_for_the_window() {
    let mut core = Core::default();
    core.rank(list(&[1], None));
    build_all(&mut core);
    let x = granted(&mut core, 10, Class::HeaderPow);
    let y = granted(&mut core, 11, Class::HeaderPow);
    core.rank(list(&[1, 2], None));
    assert!(
        core.window_short(),
        "three places held, the new window seed waits"
    );
    let joiner = request(&mut core, 11, Class::HeaderPow);
    build_all(&mut core);
    assert_eq!(
        core.take_grant(joiner),
        None,
        "no outside job joins a resident seed while the window waits"
    );
    core.returned(x);
    retire_all(&mut core);
    assert!(
        core.entry(&s(2)).is_some(),
        "the first return goes to the window seed"
    );
    build_all(&mut core);
    assert!(core.take_grant(joiner).is_some(), "then the queue moves");
    core.returned(y);
}

/// HA-R3 and §5.4: evidence pushes out the warm third, and the third's
/// refill is paid at the evidence class, not the third's own.
#[test]
fn evidence_while_the_third_is_warm_frees_it_and_the_refill_is_paid_at_evidence() {
    let mut core = Core::default();
    core.rank(list(&[1, 2], Some((3, Class::HeaderPow))));
    build_all(&mut core);
    assert_eq!(entries(&core), seeds(&[1, 2, 3]));
    let ticket = request(&mut core, 20, Class::Evidence);
    assert_eq!(
        core.entry(&s(3)).map(|entry| entry.state),
        Some(EntryState::Retiring),
        "the warm third gives its place"
    );
    build_all(&mut core);
    let lease = core.take_grant(ticket).expect("granted");
    core.returned(lease);
    retire_all(&mut core);
    assert_eq!(core.claim(), Some((s(3), Class::Evidence)));
}

#[test]
fn a_refill_whose_class_rises_wakes_the_builder_and_is_claimed_at_the_new_class() {
    let mut core = Core::default();
    core.rank(list(&[1, 2], Some((3, Class::Evidence))));
    // The window first, by rank.
    for _ in 0..2 {
        let claimed = core.claim().expect("a window build");
        assert!(core.begin(claimed));
        core.built(claimed.0);
    }
    assert_eq!(core.claim(), Some((s(3), Class::Evidence)));
    let (_, out) = core.request(s(3), Class::Chain).expect("open");
    assert!(out.contains(&Decision::WakeBuilder), "{out:?}");
    assert!(
        !core.begin((s(3), Class::Evidence)),
        "the low-class permit is refused"
    );
    assert_eq!(core.claim(), Some((s(3), Class::Chain)));
}

#[test]
fn warm_only_declines_an_unlisted_a_building_or_a_contested_third_seed() {
    let mut core = Core::default();
    core.rank(list(&[1], Some((3, Class::HeaderPow))));
    assert_eq!(
        core.request_warm(s(1)),
        Err(WarmRefused::NotWarm),
        "still building"
    );
    build_all(&mut core);
    assert!(core.request_warm(s(1)).is_ok(), "a warm window seed");
    assert_eq!(
        core.request_warm(s(9)),
        Err(WarmRefused::NotWarm),
        "unlisted"
    );
    assert!(
        core.request_warm(s(3)).is_ok(),
        "the warm third, with no job queued"
    );
    // A job holds the third and another the second outside place, so a
    // third job queues for a place.
    let third = granted(&mut core, 3, Class::HeaderPow);
    let x = granted(&mut core, 10, Class::HeaderPow);
    let _queued = request(&mut core, 11, Class::Evidence);
    assert!(!core.queue.fifo.is_empty(), "a job queues");
    assert_eq!(
        core.request_warm(s(3)),
        Err(WarmRefused::NotWarm),
        "the third while a job waits for a place"
    );
    core.returned(third);
    core.returned(x);
}

#[test]
fn a_warm_lease_is_cancelled_when_its_seed_leaves_the_list_and_freed_on_return() {
    let mut core = Core::default();
    core.rank(list(&[1], None));
    build_all(&mut core);
    let lease = core.request_warm(s(1)).expect("warm");
    let out = core.rank(list(&[2], None));
    assert!(out.contains(&Decision::Cancel { lease }), "{out:?}");
    assert!(core.entry(&s(1)).is_some(), "the in-flight hash keeps it");
    let out = core.returned(lease);
    assert_eq!(freed(&out), vec![s(1)]);
}

/// HA-R2 is a memory cap: a freed place is taken again only once its cache
/// is dropped, never in the step that frees it.
#[test]
fn a_freed_place_is_not_reused_until_its_cache_is_dropped() {
    let mut core = Core::default();
    core.rank(list(&[1, 2], Some((3, Class::HeaderPow))));
    build_all(&mut core);
    let (ticket, out) = core.request(s(20), Class::Evidence).expect("open");
    assert_eq!(freed(&out), vec![s(3)], "the warm third is freed");
    assert!(
        core.entry(&s(20)).is_none(),
        "no build while the third's cache is still held: {out:?}"
    );
    assert_eq!(
        core.entries.len(),
        CAP,
        "the retiring third holds its place"
    );
    assert_eq!(core.claim(), None);
    let out = core.retired(s(3));
    assert_eq!(
        core.entry(&s(20)).map(|entry| entry.state),
        Some(EntryState::Queued),
        "the place, once free, holds the job's build: {out:?}"
    );
    build_all(&mut core);
    assert!(core.take_grant(ticket).is_some());
}

/// A warm loan on the third would hold the place a window seed waits for;
/// overlapping loans would hold it for ever. The third is not lent while
/// the window is short.
#[test]
fn a_warm_request_on_the_third_while_the_window_waits_for_a_place_is_refused() {
    let mut core = Core::default();
    core.rank(list(&[1], Some((3, Class::CalcPow))));
    build_all(&mut core);
    let warm = core.request_warm(s(3)).expect("the warm third");
    let x = granted(&mut core, 10, Class::HeaderPow);
    let out = core.rank(list(&[1, 2], Some((3, Class::CalcPow))));
    assert!(core.window_short(), "the new window seed has no place");
    assert!(core.queue.fifo.is_empty(), "no job queues");
    assert!(out.contains(&Decision::Cancel { lease: warm }), "{out:?}");
    assert_eq!(
        core.request_warm(s(3)),
        Err(WarmRefused::NotWarm),
        "a second loan would keep the third held"
    );
    core.returned(warm);
    build_all(&mut core);
    assert!(
        core.entry(&s(2)).is_some(),
        "the window seed takes the place"
    );
    core.returned(x);
}

/// A close drops every request not yet granted: a derive that finishes
/// after it grants nothing, so no job starts during a stop.
#[test]
fn a_request_parked_on_a_building_seed_is_not_granted_after_close() {
    let mut core = Core::default();
    core.rank(list(&[1], None));
    let ticket = request(&mut core, 1, Class::Chain);
    let claimed = core.claim().expect("the window build");
    assert!(core.begin(claimed));
    core.close();
    let out = core.built(claimed.0);
    assert_eq!(
        core.take_grant(ticket),
        None,
        "a derive that finishes after the close grants nothing: {out:?}"
    );
    assert!(
        freed(&out).contains(&s(1)),
        "the cache goes: nothing holds it"
    );
}

#[test]
fn a_second_job_on_a_resident_seed_schedules_no_build() {
    let mut core = Core::default();
    core.rank(list(&[1], None));
    build_all(&mut core);
    let (ticket, _out) = core.request(s(1), Class::Chain).expect("open");
    assert!(
        core.entries
            .iter()
            .all(|entry| entry.state != EntryState::Queued),
        "a second job on a resident seed reserves nothing"
    );
    assert!(core.take_grant(ticket).is_some());
}

#[test]
fn a_stopped_waiter_leaves_and_the_next_head_is_granted() {
    let mut core = Core::default();
    core.rank(list(&[1, 2], None));
    build_all(&mut core);
    let x = granted(&mut core, 10, Class::HeaderPow);
    let first = request(&mut core, 11, Class::Evidence);
    let second = request(&mut core, 12, Class::Evidence);
    core.leave(first);
    core.returned(x);
    build_all(&mut core);
    assert!(core.take_grant(second).is_some());
}

// ----- the property test --------------------------------------------------

#[derive(Clone, Debug)]
enum Op {
    Rank(Vec<u8>, Option<(u8, Class)>),
    Request(u8, Class),
    Warm(u8),
    Return(usize),
    Leave(usize),
    Claim,
    Begin,
    Built,
    /// The shell reports one freed cache dropped.
    Retire(usize),
    Close,
}

fn class() -> impl Strategy<Value = Class> {
    prop::sample::select(Class::ALL.to_vec())
}

fn op() -> impl Strategy<Value = Op> {
    let seed = 0u8..6;
    // Weights in tenths, so a close can be rare: about one sequence in five
    // closes, most of them late.
    prop_oneof![
        10 => (prop::collection::vec(0u8..6, 1..=2), prop::option::of((0u8..6, class())))
            .prop_map(|(w, t)| Op::Rank(w, t)),
        40 => (seed.clone(), class()).prop_map(|(s, c)| Op::Request(s, c)),
        10 => seed.prop_map(Op::Warm),
        30 => any::<usize>().prop_map(Op::Return),
        10 => any::<usize>().prop_map(Op::Leave),
        20 => Just(Op::Claim),
        20 => Just(Op::Begin),
        20 => Just(Op::Built),
        30 => any::<usize>().prop_map(Op::Retire),
        1 => Just(Op::Close),
    ]
}

#[derive(Default)]
struct World {
    core: Core,
    pending: Vec<Ticket>,
    left: BTreeSet<Ticket>,
    held: Vec<LeaseId>,
    claimed: Option<(Seedhash, Class)>,
    deriving: Option<Seedhash>,
    /// Caches the core freed whose drop the shell has not reported: the
    /// model's own ledger, so I1 does not rest on the core's count.
    freed: Vec<Seedhash>,
    /// The most requests `pending` has held after any event.
    pending_max: usize,
}

impl World {
    fn take_grants(&mut self) {
        let core = &mut self.core;
        let mut still = Vec::new();
        for ticket in std::mem::take(&mut self.pending) {
            match core.take_grant(ticket) {
                Some(lease) => self.held.push(lease),
                None => still.push(ticket),
            }
        }
        self.pending = still;
    }

    fn record(&mut self, out: &[Decision]) {
        for decision in out {
            if let Decision::Free { seed } = decision {
                self.freed.push(*seed);
            }
        }
    }

    /// Entries the core holds that are not freed, plus caches freed and
    /// not yet dropped: what is in memory, or about to be.
    fn places(&self) -> usize {
        let live = self
            .core
            .entries
            .iter()
            .filter(|entry| !self.freed.contains(&entry.seed))
            .count();
        live + self.freed.len()
    }

    fn quiet(&self) -> bool {
        self.freed.is_empty()
            && self.core.queue.is_empty()
            && self.core.leases.is_empty()
            && self
                .core
                .entries
                .iter()
                .all(|e| e.state == EntryState::Resident)
    }
}

/// Run `op`; return its decisions, or `None` when it was not applicable.
fn apply(world: &mut World, op: &Op) -> Option<Vec<Decision>> {
    let out = match op {
        Op::Rank(window, third) => {
            let mut window = window.clone();
            window.dedup();
            let ranked = Ranked::new(
                s(window[0]),
                window.get(1).copied().map(s),
                third.map(|(seed, class)| (s(seed), class)),
            )
            .ok()?;
            world.core.rank(ranked)
        }
        Op::Request(seed, class) => {
            let (ticket, out) = world.core.request(s(*seed), *class)?;
            world.pending.push(ticket);
            out
        }
        Op::Warm(seed) => {
            let before = world.core.entries.len();
            let outside = !world.core.in_window(&s(*seed));
            let contested = !world.core.queue.fifo.is_empty() || world.core.window_short();
            if let Ok(lease) = world.core.request_warm(s(*seed)) {
                assert!(
                    !(outside && contested),
                    "I7: a warm lease on an outside seed while a job or a window seed waits for a place"
                );
                world.held.push(lease);
            }
            assert_eq!(
                world.core.entries.len(),
                before,
                "I5: warm-only schedules no build"
            );
            Vec::new()
        }
        Op::Return(pick) => {
            if world.held.is_empty() {
                return None;
            }
            let lease = world.held.swap_remove(pick % world.held.len());
            world.core.returned(lease)
        }
        Op::Leave(pick) => {
            if world.pending.is_empty() {
                return None;
            }
            let ticket = world.pending.swap_remove(pick % world.pending.len());
            world.left.insert(ticket);
            world.core.leave(ticket)
        }
        Op::Claim => {
            if world.deriving.is_some() {
                return None;
            }
            world.claimed = world.core.claim();
            Vec::new()
        }
        Op::Begin => {
            let claimed = world.claimed.take()?;
            if world.core.begin(claimed) {
                world.deriving = Some(claimed.0);
            }
            Vec::new()
        }
        Op::Built => {
            let seed = world.deriving.take()?;
            world.core.built(seed)
        }
        Op::Retire(pick) => {
            if world.freed.is_empty() {
                return None;
            }
            let seed = world.freed.swap_remove(pick % world.freed.len());
            world.core.retired(seed)
        }
        Op::Close => {
            // Every request not yet granted returns stopped.
            let out = world.core.close();
            world.take_grants();
            world.left.extend(world.pending.drain(..));
            out
        }
    };
    world.record(&out);
    world.take_grants();
    Some(out)
}

fn check(world: &World, op: &Op, before: &Core, out: &[Decision]) {
    let core = &world.core;
    // I7: no warm lease is lendable on an outside seed while a job queues
    // or a window seed is short of a place. Checked after every event, not
    // only on a warm request, so the rare state is seen when it occurs.
    if !core.queue.fifo.is_empty() || core.window_short() {
        if let Some((third, _)) = core.third() {
            assert!(
                !core.warm_lendable(&third),
                "I7: a warm lease on an outside seed while a job or a window seed waits for a place"
            );
        }
    }
    // I1: the cap, a build in progress and a cache not yet dropped counted.
    assert!(world.places() <= CAP, "I1: {} places", world.places());
    // I6: one entry per seed.
    let unique: BTreeSet<[u8; 32]> = entries(core);
    assert_eq!(
        unique.len(),
        core.entries.len(),
        "I6: two entries for one seed"
    );
    for lease in &core.leases {
        if before.leases.iter().any(|held| held.id == lease.id) {
            continue;
        }
        // A grant is made on a built cache, never one being dropped,
        // and never after a close. It is state, not a decision.
        assert!(!before.closed, "a grant after close");
        assert!(
            !world.freed.contains(&lease.seed),
            "a grant on a cache being dropped"
        );
        assert_eq!(
            core.entry(&lease.seed).map(|entry| entry.state),
            Some(EntryState::Resident),
            "a grant on a cache not built"
        );
    }
    for decision in out {
        if let Decision::Free { seed } = decision {
            // I2: a window seed is never freed while the hasher is open.
            assert!(
                core.closed || !core.in_window(seed),
                "I2: freed window seed {seed}"
            );
            // I4: nothing freed with a lease on it.
            assert_eq!(core.leases_on(seed), 0, "I4: freed {seed} with a lease");
        }
    }
    // I6: a resident seed that was not freed is not rebuilt.
    for entry in &before.entries {
        let was_freed = out.contains(&Decision::Free { seed: entry.seed });
        if entry.state == EntryState::Resident && !was_freed {
            if let Some(now) = core.entry(&entry.seed) {
                assert_eq!(
                    now.state,
                    EntryState::Resident,
                    "I6: {} rebuilt",
                    entry.seed
                );
            }
        }
    }
    // I3: outside jobs leave the queue in arrival order. A stop or a list
    // change may take one from the middle; only the head is ever granted.
    if !matches!(op, Op::Rank(..) | Op::Leave(_)) {
        let after: BTreeSet<Ticket> = core.queue.fifo.iter().map(|waiter| waiter.ticket).collect();
        let mut gone = before
            .queue
            .fifo
            .iter()
            .map(|waiter| after.contains(&waiter.ticket));
        // Once a ticket stays, every later ticket stays.
        let mut kept = false;
        for stays in &mut gone {
            if stays {
                kept = true;
            } else {
                assert!(
                    !kept,
                    "I3: a ticket left the queue ahead of one in front of it"
                );
            }
        }
    }
}

/// Finish every build, drop every freed cache and return every lease until
/// nothing is left to do.
fn drain(world: &mut World) {
    for _ in 0..10_000 {
        if let Some(seed) = world.freed.pop() {
            let out = world.core.retired(seed);
            world.record(&out);
            continue;
        }
        if let Some(seed) = world.deriving.take() {
            let out = world.core.built(seed);
            world.record(&out);
        }
        if let Some(claimed) = world.claimed.take() {
            if world.core.begin(claimed) {
                world.deriving = Some(claimed.0);
                continue;
            }
        }
        world.take_grants();
        if let Some(lease) = world.held.pop() {
            let out = world.core.returned(lease);
            world.record(&out);
            continue;
        }
        if let Some(claimed) = world.core.claim() {
            world.claimed = Some(claimed);
            continue;
        }
        world.take_grants();
        if world.held.is_empty()
            && world.claimed.is_none()
            && world.deriving.is_none()
            && world.freed.is_empty()
        {
            return;
        }
    }
    panic!("the drain did not settle");
}

fn listed(core: &Core) -> BTreeSet<[u8; 32]> {
    let mut seeds: BTreeSet<[u8; 32]> = core.window().iter().map(|s| *s.as_bytes()).collect();
    if let Some((third, _)) = core.third() {
        seeds.insert(*third.as_bytes());
    }
    seeds
}

fn fresh_quiet(list: &Ranked) -> BTreeSet<[u8; 32]> {
    let mut core = Core::default();
    core.rank(list.clone());
    build_all(&mut core);
    entries(&core)
}

/// Ordinary runs use 2,048 cases (about 5 s in a debug build).
/// `PROPTEST_CASES` replaces that number; the nightly runs 8,192.
///
/// Not proptest's default of 256: I7's state (the window grows while the
/// third and the other outside place are both leased, and no job queues)
/// is rare, and 256 cases missed the warm rule's red edit where 1,024 and
/// 2,048 caught it on every run. Set here, not left to
/// [`ProptestConfig::default`], which reads the variable once per process
/// and caches it.
fn proptest_config() -> ProptestConfig {
    let cases = match std::env::var("PROPTEST_CASES") {
        Ok(raw) => raw
            .parse()
            .unwrap_or_else(|_| panic!("PROPTEST_CASES must be a u32, got {raw}")),
        Err(std::env::VarError::NotPresent) => 2_048,
        Err(std::env::VarError::NotUnicode(_)) => panic!("PROPTEST_CASES is not Unicode"),
    };
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn random_sequences_hold_the_invariants_quiesce_to_the_list_and_grant_every_request(
        ops in prop::collection::vec(op(), 1..80)
    ) {
        run_sequence(&ops)?;
    }
}

/// One sequence of the property above: every invariant after every event,
/// then liveness once drained.
fn run_sequence(ops: &[Op]) -> Result<(), TestCaseError> {
    let mut world = World::default();
    for op in ops {
        let before = Core {
            list: world.core.list.clone(),
            entries: world.core.entries.clone(),
            queue: world.core.queue.clone(),
            leases: world.core.leases.clone(),
            closed: world.core.closed,
            ..Core::default()
        };
        let Some(out) = apply(&mut world, op) else {
            continue;
        };
        check(&world, op, &before, &out);
        // The published `quiet` is the model's own quiescence, read
        // off its ledger of drops, claims and derives, after every
        // event. Red edit: drop the lease term, the entry term or
        // the claim term from `Core::quiet`.
        let at_rest = world.quiet() && world.claimed.is_none() && world.deriving.is_none();
        prop_assert_eq!(world.core.quiet(), at_rest, "quiet after {:?}", op);
        // The published `waiting` is the model's own count of requests
        // neither granted nor left. Red edit: count only the fifo in
        // `Core::waiting`.
        prop_assert_eq!(
            world.core.waiting(),
            world.pending.len(),
            "waiting after {:?}",
            op
        );
        // The published `waiting_max` is the most the model has counted
        // waiting after any event. Red edit: drop the raise at the end
        // of `Core::request`.
        world.pending_max = world.pending_max.max(world.pending.len());
        prop_assert_eq!(
            world.core.waiting_max(),
            world.pending_max,
            "waiting_max after {:?}",
            op
        );
        // A job that waits always shows: no published state has a
        // waiter beside caches that are all warm.
        prop_assert!(
            world.core.queue.is_empty()
                || !world.core.leases.is_empty()
                || world
                    .core
                    .entries
                    .iter()
                    .any(|entry| entry.state != EntryState::Resident),
            "a job waits and nothing shows it, after {:?}",
            op
        );
        // HA-R5: at quiescence the entries are the list, and a fresh
        // core fed the same list reaches the same entries.
        if world.quiet() && world.claimed.is_none() && world.deriving.is_none() {
            if world.core.closed {
                prop_assert!(world.core.entries.is_empty(), "a closed core holds nothing");
            } else if let Some(list) = world.core.list.clone() {
                prop_assert_eq!(entries(&world.core), listed(&world.core));
                prop_assert_eq!(entries(&world.core), fresh_quiet(&list));
            }
        }
    }
    // Liveness: draining grants every request that did not stop.
    drain(&mut world);
    prop_assert!(
        world.pending.is_empty(),
        "never granted: {:?}",
        world.pending
    );
    prop_assert!(world.core.queue.is_empty());
    if world.core.closed {
        prop_assert!(world.core.entries.is_empty(), "a closed core holds nothing");
    } else if let Some(list) = world.core.list.clone() {
        prop_assert_eq!(entries(&world.core), fresh_quiet(&list));
    }
    Ok(())
}

/// The two failures `proptest-regressions/core_tests.txt` records, run by
/// value. The file replays them by seed, and a seed names a sequence only
/// under the generator that drew it, which a proptest or rand release may
/// change (proptest 1.12 moved to rand 0.10); the shrunk sequences the
/// file's comments carry are the cases.
#[test]
fn the_recorded_property_failures_hold_by_value() {
    use Class::Chain;
    let first = [
        Op::Rank(vec![0], None),
        Op::Rank(vec![0, 1], None),
        Op::Request(4, Chain),
        Op::Claim,
        Op::Claim,
        Op::Claim,
        Op::Request(2, Chain),
        Op::Rank(vec![0, 1], None),
        Op::Request(4, Chain),
        Op::Claim,
        Op::Begin,
        Op::Built,
        Op::Rank(vec![4], None),
    ];
    run_sequence(&first).expect("the first recorded sequence");
    let second = [Op::Request(0, Chain), Op::Claim, Op::Leave(0)];
    run_sequence(&second).expect("the second recorded sequence");
}
