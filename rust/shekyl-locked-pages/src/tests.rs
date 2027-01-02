// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The arena's tests. Each makes its own arena and keeps it for the rest of
//! the test binary, as `start` keeps the process's: a handle borrows its
//! arena for `'static`. The production `start` runs once per process, so
//! `start_makes_one_arena_per_process` calls it under `RunUnlocked` here,
//! and `a_refusing_start_gives_no_unprotected_capability` calls it under
//! `Refuse` in a child process.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use zeroize::Zeroize;

use super::*;

/// The arenas the tests made, kept reachable for the rest of the run so
/// that nothing reports them as leaked.
static KEPT: Mutex<Vec<&'static Arena>> = Mutex::new(Vec::new());

/// An arena for one test, kept for the rest of the run. Logic tests run it
/// unprotected if the host will not lock it; the tests of the protection
/// itself ask for `OnRefusal::Refuse`.
fn kept(plan: &Plan, on_refusal: OnRefusal) -> &'static Arena {
    let arena = Arena::new(plan, on_refusal).expect("the test arena maps");
    let arena: &'static Arena = Box::leak(Box::new(arena));
    KEPT.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(arena);
    arena
}

fn address<const N: usize>(slot: &HeapSecret<N>) -> usize {
    slot.as_array().as_ptr().addr()
}

/// One `N`-byte slot, reserved and drawn as a one-slot unit.
fn drawn<const N: usize>(arena: &'static Arena) -> HeapSecret<N> {
    let mut reservation = arena
        .reserve(&Need::new("a test slot").bytes::<N>(1))
        .expect("the plan has room");
    HeapSecret::zeroed_in(&mut reservation)
}

/// How many slots of `stride` bytes `arena` has free.
fn free(arena: &Arena, stride: usize) -> usize {
    arena
        .class_of(stride)
        .map_or(0, |class| arena.free_count(class))
}

/// This unit's live secrets in ordinary memory, from the process's record.
/// Each test names its own unit, so tests running at once do not mix.
fn recorded(unit: &str) -> Vec<(usize, usize)> {
    ordinary_memory_record()
        .into_iter()
        .filter(|held| held.unit == unit)
        .map(|held| (held.len, held.count))
        .collect()
}

#[test]
fn a_plan_rounds_lengths_to_the_slot_alignment_and_runs_to_pages() {
    let plan = Plan::new()
        .bytes::<32>(3)
        .bytes::<20>(2) // 20 rounds to 32: one count of 5
        .bytes::<2400>(1)
        .bytes::<64>(0); // a count of zero takes no run
    let layout = plan.layout(4096).expect("fits");
    let runs: Vec<(usize, usize, usize)> = layout
        .runs
        .iter()
        .map(|run| (run.stride, run.offset, run.count.as_usize()))
        .collect();
    assert_eq!(runs, vec![(32, 0, 5), (2400, 4096, 1)]);
    assert_eq!(layout.body_len, 8192);
}

#[test]
fn a_plan_too_long_to_map_is_refused_not_wrapped() {
    let plan = Plan::new().bytes::<4096>(usize::MAX);
    assert!(plan.layout(4096).is_none());
    assert!(plan.locked_len().is_none());
    let refused = Arena::new(&plan, OnRefusal::RunUnlocked).expect_err("cannot map");
    assert_eq!(refused.step, Step::Map);
    assert_eq!(refused.code, None);
    assert_eq!(refused.needed, None);

    // A slot index is a `u32`.
    let plan = Plan::new().bytes::<16>(usize::try_from(u64::from(u32::MAX) + 1).expect("64-bit"));
    assert!(plan.layout(4096).is_none());

    // A step of zero is not a length to round to.
    assert_eq!(os::round_up(8, 0), None);
}

/// A value the size of no other test's: 40 bytes, a 48-byte slot.
struct Forty([u8; 40]);

const TOY_UNIT: Need = Need::new("a toy unit")
    .bytes::<32>(2)
    .bytes::<20>(1) // 20 rounds to 32, as `Plan` rounds it
    .values::<Forty>(1);

#[test]
fn a_need_sums_each_length_once_and_a_plan_counts_it_per_unit() {
    assert_eq!(TOY_UNIT.unit(), "a toy unit");
    assert_eq!(TOY_UNIT.slots(), 4);
    assert_eq!(TOY_UNIT.by_stride(), vec![(32, 3), (48, 1)]);
    let names: Vec<&str> = TOY_UNIT.type_names().collect();
    assert_eq!(
        names,
        vec![
            core::any::type_name::<HeapSecret<32>>(),
            core::any::type_name::<HeapSecret<20>>(),
            core::any::type_name::<Forty>(),
        ]
    );

    // Three units of it, beside a fixed slot the plan counts on its own.
    let plan = Plan::new().bytes::<32>(1).need(&TOY_UNIT, 3);
    assert_eq!(plan, Plan::new().bytes::<32>(10).values::<Forty>(3));

    // A count past `usize` saturates, and the plan is then refused.
    let plan = Plan::new().need(&TOY_UNIT, usize::MAX);
    assert!(plan.layout(4096).is_none());
}

#[test]
fn a_slot_starts_zero_and_is_wiped_when_dropped() {
    let arena = kept(&Plan::new().bytes::<32>(1), OnRefusal::RunUnlocked);
    let mut slot = drawn::<32>(arena);
    assert_eq!(slot.as_array(), &[0u8; 32]);
    slot.as_array_mut().fill(0xa5);
    let at = address(&slot);
    drop(slot);

    // The one slot is handed out again: the same bytes, now zero.
    let again = drawn::<32>(arena);
    assert_eq!(address(&again), at);
    assert_eq!(again.as_array(), &[0u8; 32]);
}

#[test]
fn zeroize_wipes_the_slot_in_place() {
    let arena = kept(&Plan::new().bytes::<32>(1), OnRefusal::RunUnlocked);
    let mut reservation = arena
        .reserve(&Need::new("a copied secret").bytes::<32>(1))
        .expect("room");
    let mut slot = HeapSecret::copied_from_in(&mut reservation, &[7u8; 32]);
    assert_eq!(slot.as_array(), &[7u8; 32]);
    let at = address(&slot);
    slot.zeroize();
    assert_eq!(address(&slot), at);
    assert_eq!(slot.as_array(), &[0u8; 32]);
}

#[test]
fn a_full_arena_and_an_unplanned_length_refuse_the_admission() {
    let arena = kept(&Plan::new().bytes::<64>(2), OnRefusal::RunUnlocked);
    let one = Need::new("one 64-byte secret").bytes::<64>(1);
    let first = arena.reserve(&one).expect("first");
    let second = arena.reserve(&one).expect("second");
    assert_eq!(
        arena.reserve(&one).map(drop),
        Err(Full {
            unit: "one 64-byte secret",
            len: 64,
            needed: 1,
            free: 0,
            planned: 2,
        })
    );
    assert_eq!(
        arena
            .reserve(&Need::new("a 128-byte secret").bytes::<128>(1))
            .map(drop),
        Err(Full {
            unit: "a 128-byte secret",
            len: 128,
            needed: 1,
            free: 0,
            planned: 0,
        })
    );
    drop(first);
    let third = arena.reserve(&one).expect("a reservation was given back");
    drop((second, third));
}

#[test]
fn a_full_refusals_message_names_the_unit_and_the_counts() {
    let full = Full {
        unit: "an RPC session",
        len: 64,
        needed: 3,
        free: 1,
        planned: 20,
    };
    assert_eq!(
        full.to_string(),
        "the locked arena is full: an RPC session needs 3 slots of 64 bytes, and 1 of the 20 \
         planned are free"
    );
    let unplanned = Full {
        planned: 0,
        free: 0,
        ..full
    };
    assert_eq!(
        unplanned.to_string(),
        "the locked arena was planned with no 64-byte slot, and an RPC session needs 3"
    );
}

#[test]
fn a_reservation_takes_every_length_or_none() {
    let arena = kept(
        &Plan::new().bytes::<32>(4).values::<Forty>(1),
        OnRefusal::RunUnlocked,
    );
    let holds_the_forty = arena
        .reserve(&Need::new("the one 48-byte slot").values::<Forty>(1))
        .expect("room");
    // The toy unit's 32-byte slots are free, its 48-byte one is not: the
    // admission is refused, and takes none of the 32-byte slots.
    assert_eq!(
        arena.reserve(&TOY_UNIT).map(drop),
        Err(Full {
            unit: "a toy unit",
            len: 48,
            needed: 1,
            free: 0,
            planned: 1,
        })
    );
    assert_eq!(free(arena, 32), 4);
    drop(holds_the_forty);
    let toy = arena.reserve(&TOY_UNIT).expect("room now");
    assert_eq!(free(arena, 32), 1);
    assert_eq!(free(arena, 48), 0);
    drop(toy);
    assert_eq!((free(arena, 32), free(arena, 48)), (4, 1));
}

/// The unit gate (`LS-Q12`): a unit built against a reservation of exactly
/// its need draws every slot, and none past it.
#[test]
fn a_unit_built_against_its_need_draws_every_slot() {
    let arena = kept(&Plan::new().need(&TOY_UNIT, 1), OnRefusal::RunUnlocked);
    let mut reservation = arena.reserve(&TOY_UNIT).expect("room");
    assert_eq!(reservation.undrawn(), 4);
    let a = HeapSecret::<32>::zeroed_in(&mut reservation);
    let b = HeapSecret::<32>::copied_from_in(&mut reservation, &[1; 32]);
    let c = HeapSecret::<20>::zeroed_in(&mut reservation);
    let d = Locked::new_in(&mut reservation, Forty([0; 40]));
    assert_eq!(reservation.undrawn(), 0);
    drop((a, b, c, d, reservation));
    assert_eq!((free(arena, 32), free(arena, 48)), (3, 1));
}

#[test]
#[should_panic(
    expected = "a toy unit drew a shekyl_locked_pages::slot::HeapSecret<32> (32-byte slot) past \
                its declared need"
)]
fn a_draw_past_the_need_ends_the_process_naming_the_unit_and_type() {
    let arena = kept(&Plan::new().need(&TOY_UNIT, 1), OnRefusal::RunUnlocked);
    let mut reservation = arena.reserve(&TOY_UNIT).expect("room");
    let _drawn: Vec<HeapSecret<32>> = (0..3)
        .map(|_| HeapSecret::zeroed_in(&mut reservation))
        .collect();
    // A fourth 32-byte secret is one more than the need counts.
    let _past = HeapSecret::<32>::zeroed_in(&mut reservation);
}

#[test]
#[should_panic(
    expected = "a toy unit drew a shekyl_locked_pages::slot::HeapSecret<64> (64-byte \
                           slot) past its declared need"
)]
fn a_draw_of_a_length_the_need_never_counted_ends_the_process() {
    let arena = kept(&Plan::new().need(&TOY_UNIT, 1), OnRefusal::RunUnlocked);
    let mut reservation = arena.reserve(&TOY_UNIT).expect("room");
    let _never = HeapSecret::<64>::zeroed_in(&mut reservation);
}

/// `LS-Q11`: a reservation is given back when its unit never completes.
/// The unit draws part of its need and is abandoned: every slot, drawn or
/// not, is free again and zero.
#[test]
fn a_unit_that_never_completes_gives_every_slot_back() {
    let arena = kept(&Plan::new().need(&TOY_UNIT, 1), OnRefusal::RunUnlocked);
    let mut reservation = arena.reserve(&TOY_UNIT).expect("room");
    let mut part = HeapSecret::<32>::zeroed_in(&mut reservation);
    part.as_array_mut().fill(0x33);
    let mut held = Locked::new_in(&mut reservation, Forty([0; 40]));
    held.0.fill(0x44);
    assert_eq!(reservation.undrawn(), 2);
    assert_eq!((free(arena, 32), free(arena, 48)), (0, 0));

    // The admission fails before the unit is whole: the handles and the
    // reservation are dropped, in either order.
    drop(reservation);
    assert_eq!((free(arena, 32), free(arena, 48)), (2, 0));
    drop((part, held));
    assert_eq!((free(arena, 32), free(arena, 48)), (3, 1));

    // The whole unit reserves again, and every slot it draws is zero.
    let mut again = arena.reserve(&TOY_UNIT).expect("every slot came back");
    for _ in 0..3 {
        assert_eq!(
            HeapSecret::<32>::zeroed_in(&mut again).as_array(),
            &[0u8; 32]
        );
    }
    let forty = Locked::new_in(&mut again, Forty([9; 40]));
    drop(forty);
    assert_eq!(drawn::<48>(arena).as_array(), &[0u8; 48]);
}

/// Two admissions at once, for more than the arena holds: each is whole or
/// refused, and none leaves part of a unit taken.
#[test]
fn admissions_at_once_are_each_whole_or_refused() {
    // Room for five toy units of 32-byte slots, twelve admitters.
    let need = Need::new("a racing unit").bytes::<32>(3).bytes::<64>(2);
    let arena = kept(&Plan::new().need(&need, 5), OnRefusal::RunUnlocked);
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(12));
    let threads: Vec<_> = (0..12)
        .map(|_| {
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                arena.reserve(&need)
            })
        })
        .collect();
    let results: Vec<Result<Reservation, Full>> = threads
        .into_iter()
        .map(|thread| thread.join().expect("the thread ran"))
        .collect();
    let granted = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(granted, 5, "exactly the units the arena holds");
    for reservation in results.iter().flatten() {
        assert_eq!(reservation.undrawn(), 5, "each unit is whole");
    }
    assert_eq!((free(arena, 32), free(arena, 64)), (0, 0));
    drop(results);
    assert_eq!((free(arena, 32), free(arena, 64)), (15, 10));
}

#[test]
fn slots_are_aligned_apart_and_inside_the_body() {
    let arena = kept(
        &Plan::new().bytes::<48>(100).bytes::<16>(300),
        OnRefusal::RunUnlocked,
    );
    let mut reservation = arena
        .reserve(&Need::new("every slot").bytes::<48>(100).bytes::<16>(300))
        .expect("room");
    let wide: Vec<HeapSecret<48>> = (0..100)
        .map(|_| HeapSecret::zeroed_in(&mut reservation))
        .collect();
    let narrow: Vec<HeapSecret<16>> = (0..300)
        .map(|_| HeapSecret::zeroed_in(&mut reservation))
        .collect();
    let body = arena.mapping().body().as_ptr().addr();
    let end = body + arena.locked_len();

    let mut starts: Vec<(usize, usize)> = wide
        .iter()
        .map(|slot| (address(slot), 48))
        .chain(narrow.iter().map(|slot| (address(slot), 16)))
        .collect();
    starts.sort_unstable();
    for &(at, len) in &starts {
        assert_eq!(at % SLOT_ALIGN, 0, "aligned");
        assert!(at >= body && at + len <= end, "inside the body");
    }
    for pair in starts.windows(2) {
        assert!(pair[0].0 + pair[0].1 <= pair[1].0, "no two slots overlap");
    }
}

/// How many `Counted` values were dropped.
static DROPPED: AtomicUsize = AtomicUsize::new(0);

/// An inline value that counts its drops.
struct Counted {
    bytes: [u8; 40],
}

impl Drop for Counted {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn a_held_value_is_written_in_place_dropped_once_and_wiped() {
    // `Counted` is 40 bytes; a 48-byte run holds it.
    let arena = kept(&Plan::new().values::<Counted>(1), OnRefusal::RunUnlocked);
    let mut reservation = arena
        .reserve(&Need::new("a counted value").values::<Counted>(1))
        .expect("room");
    let mut held = Locked::new_in(&mut reservation, Counted { bytes: [0; 40] });
    held.bytes.fill(0x5a);
    let at = (&raw const *held).addr();
    assert_eq!(at % SLOT_ALIGN, 0);
    let before = DROPPED.load(Ordering::SeqCst);
    drop(held);
    assert_eq!(DROPPED.load(Ordering::SeqCst), before + 1);

    // The slot is the one 48-byte slot, and it is zero.
    let again = drawn::<48>(arena);
    assert_eq!(address(&again), at);
    assert_eq!(again.as_array(), &[0u8; 48]);
}

#[test]
fn the_receipt_signers_pattern_starts_empty_and_writes_in_place() {
    let arena = kept(
        &Plan::new().values::<Option<[u8; 64]>>(1),
        OnRefusal::RunUnlocked,
    );
    let mut reservation = arena
        .reserve(&Need::new("a receipt signer").values::<Option<[u8; 64]>>(1))
        .expect("room");
    let mut held = Locked::<Option<[u8; 64]>>::new_in(&mut reservation, None);
    assert!(held.is_none());
    let key = held.insert([0u8; 64]);
    key[0] = 7;
    assert_eq!(held.as_ref().map(|key| key[0]), Some(7));
}

#[test]
fn handles_cross_threads_and_slots_are_taken_and_given_back_concurrently() {
    let arena = kept(&Plan::new().bytes::<32>(8), OnRefusal::RunUnlocked);
    let threads: Vec<_> = (0u8..8)
        .map(|n| {
            std::thread::spawn(move || {
                for _ in 0..50 {
                    let mut slot = drawn::<32>(arena);
                    slot.as_array_mut().fill(n);
                    assert!(
                        slot.as_array().iter().all(|byte| *byte == n),
                        "no other thread wrote it"
                    );
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("the thread ran");
    }
    assert_eq!(free(arena, 32), 8, "all given back");
    let mut reservation = arena
        .reserve(&Need::new("all eight").bytes::<32>(8))
        .expect("room");
    let all: Vec<HeapSecret<32>> = (0..8)
        .map(|_| HeapSecret::zeroed_in(&mut reservation))
        .collect();
    assert!(all.iter().all(|slot| slot.as_array() == &[0u8; 32]));
}

/// A reservation is made in one task and drawn in another, and a handle
/// crosses an actor's mailbox, so each is `Send`.
#[test]
fn a_reservation_and_its_handles_cross_threads() {
    fn sendable<T: Send>(value: T) -> T {
        value
    }
    let arena = kept(&Plan::new().need(&TOY_UNIT, 1), OnRefusal::RunUnlocked);
    let reservation = sendable(arena.reserve(&TOY_UNIT).expect("room"));
    let (reservation, secret, held) = std::thread::spawn(move || {
        let mut reservation = reservation;
        let secret = HeapSecret::<32>::copied_from_in(&mut reservation, &[3; 32]);
        let held = Locked::new_in(&mut reservation, Forty([4; 40]));
        (sendable(reservation), sendable(secret), sendable(held))
    })
    .join()
    .expect("the thread ran");
    assert_eq!(reservation.undrawn(), 2);
    assert_eq!(secret.as_array(), &[3; 32]);
    assert_eq!(held.0, [4; 40]);
}

/// The desk wallet's admission with room free: the slots come from the
/// arena, and nothing is recorded in ordinary memory (Rick, 2027-01-01).
#[test]
fn a_desk_wallets_admission_with_room_free_takes_arena_slots() {
    const UNIT: &str = "a desk unit with room";
    let need = Need::new(UNIT).bytes::<32>(2).values::<Forty>(1);
    let arena = kept(&Plan::new().need(&need, 1), OnRefusal::RunUnlocked);
    let capability = Unprotected::new();
    let mut reservation = arena.reserve_or_unprotected(&need, &capability);
    assert_eq!(
        (free(arena, 32), free(arena, 48)),
        (0, 0),
        "taken from the arena"
    );
    let body = arena.mapping().body().as_ptr().addr()..;
    let secret = HeapSecret::<32>::zeroed_in(&mut reservation);
    let held = Locked::new_in(&mut reservation, Forty([1; 40]));
    assert!(body.contains(&address(&secret)), "the slot is in the arena");
    assert!(
        body.contains(&(&raw const *held).addr()),
        "the slot is in the arena"
    );
    assert!(recorded(UNIT).is_empty(), "nothing in ordinary memory");
    assert_eq!(
        format!("{reservation:?}"),
        format!("Reservation {{ unit: {UNIT:?}, in: \"arena\", undrawn: 1 }}")
    );
}

/// The desk wallet's admission past the arena: the whole unit goes to
/// ordinary memory, drawn as an arena reservation is, and recorded per live
/// handle, not per reservation (`LS-Q3`, `LS-Q11`).
#[test]
fn a_desk_wallets_admission_past_the_arena_is_recorded_while_its_handles_live() {
    const UNIT: &str = "a desk unit past the arena";
    let need = Need::new(UNIT).bytes::<32>(2).values::<Forty>(1);
    // Room for the 32-byte slots but not the 48-byte one: the arena refuses
    // the unit, and none of it is taken from the arena.
    let arena = kept(&Plan::new().bytes::<32>(2), OnRefusal::RunUnlocked);
    let capability = Unprotected::new();
    let mut reservation = arena.reserve_or_unprotected(&need, &capability);
    assert_eq!(free(arena, 32), 2, "the arena gave nothing");
    assert_eq!(reservation.undrawn(), 3);
    assert!(recorded(UNIT).is_empty(), "nothing drawn, nothing recorded");

    let mut secret = HeapSecret::<32>::zeroed_in(&mut reservation);
    assert_eq!(secret.as_array(), &[0u8; 32], "starts zero");
    assert_eq!(address(&secret) % SLOT_ALIGN, 0, "aligned as a slot");
    secret.as_array_mut().fill(0x77);
    let held = Locked::new_in(&mut reservation, Forty([5; 40]));
    assert_eq!(recorded(UNIT), vec![(32, 1), (48, 1)]);

    // The reservation goes; what it drew is still in ordinary memory.
    drop(reservation);
    assert_eq!(recorded(UNIT), vec![(32, 1), (48, 1)]);
    drop(held);
    assert_eq!(recorded(UNIT), vec![(32, 1)]);
    drop(secret);
    assert!(recorded(UNIT).is_empty());
}

#[test]
#[should_panic(
    expected = "an unprotected unit drew a shekyl_locked_pages::slot::HeapSecret<32> \
                (32-byte slot) past its declared need"
)]
fn a_desk_wallets_reservation_in_ordinary_memory_refuses_a_draw_past_its_need() {
    let need = Need::new("an unprotected unit").bytes::<32>(1);
    let arena = kept(&Plan::new(), OnRefusal::RunUnlocked);
    let capability = Unprotected::new();
    let mut reservation = arena.reserve_or_unprotected(&need, &capability);
    let _first = HeapSecret::<32>::zeroed_in(&mut reservation);
    let _past = HeapSecret::<32>::zeroed_in(&mut reservation);
}

/// A need whose lengths' counts sum past `usize` is admitted to ordinary
/// memory without allocating, and reading what is left of it saturates, as
/// the need's own count does: neither `undrawn` nor `Debug` overflows.
#[test]
fn an_ordinary_reservation_past_usize_slots_reads_saturated() {
    let need = Need::new("a unit past usize")
        .bytes::<32>(usize::MAX)
        .bytes::<64>(1);
    assert_eq!(need.slots(), usize::MAX);
    let arena = kept(&Plan::new(), OnRefusal::RunUnlocked);
    let capability = Unprotected::new();
    let reservation = arena.reserve_or_unprotected(&need, &capability);
    assert_eq!(reservation.undrawn(), usize::MAX);
    assert!(format!("{reservation:?}").contains(&usize::MAX.to_string()));
}

/// The production `start`, under `RunUnlocked`: one arena per process, and
/// the desk wallet's capability with it. `Refuse`, which gives no
/// capability, is its own process's start
/// (`a_refusing_start_gives_no_unprotected_capability`).
#[test]
fn start_makes_one_arena_per_process() {
    let plan = Plan::new().need(&TOY_UNIT, 1);
    let started = start(&plan, OnRefusal::RunUnlocked).expect("the first start");
    assert!(started.unprotected().is_some(), "RunUnlocked gives it");
    let mut reservation = started.arena().reserve(&TOY_UNIT).expect("room");
    assert_eq!(
        HeapSecret::<32>::zeroed_in(&mut reservation).as_array(),
        &[0u8; 32]
    );
    assert_eq!(
        start(&plan, OnRefusal::RunUnlocked).map(drop),
        Err(StartError::AlreadyStarted)
    );
}

#[test]
fn debug_prints_no_byte_of_a_slot() {
    let arena = kept(
        &Plan::new().bytes::<16>(1).values::<[u8; 16]>(1),
        OnRefusal::RunUnlocked,
    );
    let mut reservation = arena
        .reserve(&Need::new("two shown").bytes::<16>(1).values::<[u8; 16]>(1))
        .expect("room");
    let mut slot = HeapSecret::<16>::zeroed_in(&mut reservation);
    slot.as_array_mut().fill(0x41);
    assert_eq!(format!("{slot:?}"), "HeapSecret<16>(..)");
    let held = Locked::new_in(&mut reservation, [0x41u8; 16]);
    assert_eq!(format!("{held:?}"), "Locked<16 bytes>(..)");
    assert_eq!(
        format!("{reservation:?}"),
        "Reservation { unit: \"two shown\", in: \"arena\", undrawn: 0 }"
    );
    assert_eq!(format!("{:?}", Unprotected::new()), "Unprotected");
}

/// Linux: the kernel's own account of the arena's pages. The body is
/// locked (`lo`), kept out of a core dump (`dd`) and wiped in a forked
/// child (`wf`); each guard page has no access (`---p`).
#[cfg(all(target_os = "linux", not(miri)))]
#[test]
fn linux_reports_the_body_locked_marked_and_the_guards_inaccessible() {
    let arena = kept(&Plan::new().bytes::<4096>(2), OnRefusal::Refuse);
    assert_eq!(arena.protection(), Protection::Protected);
    let body = arena.mapping().body().as_ptr().addr();
    let (first, last, page) = arena.mapping().guards();

    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("/proc/self/smaps");
    let regions = smaps_regions(&smaps);
    let find = |at: usize| {
        regions
            .iter()
            .find(|region| region.start <= at && at < region.end)
            .unwrap_or_else(|| panic!("no mapping holds {at:#x}"))
    };

    let body_region = find(body);
    assert!(
        body_region.end >= body + arena.locked_len(),
        "the body is one region"
    );
    for flag in ["lo", "dd", "wf"] {
        assert!(
            body_region.flags.iter().any(|f| f == flag),
            "the body's VmFlags lack {flag}: {:?}",
            body_region.flags
        );
    }
    for guard in [first, last] {
        let region = find(guard);
        assert_eq!(region.perms, "---p", "the guard at {guard:#x}");
        assert!(region.end >= guard + page);
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
struct SmapsRegion {
    start: usize,
    end: usize,
    perms: String,
    flags: Vec<String>,
}

#[cfg(all(target_os = "linux", not(miri)))]
fn smaps_regions(smaps: &str) -> Vec<SmapsRegion> {
    let mut regions: Vec<SmapsRegion> = Vec::new();
    for line in smaps.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if let Some(region) = regions.last_mut() {
                region.flags = flags.split_whitespace().map(str::to_owned).collect();
            }
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        regions.push(SmapsRegion {
            start,
            end,
            perms: perms.to_owned(),
            flags: Vec::new(),
        });
    }
    assert!(!regions.is_empty(), "smaps listed no mapping");
    regions
}

/// Run the ignored test `test` in a child of this binary, with `env` set.
/// The child returns at once without that variable, so each `proof` is
/// what shows the body ran. A child whose filter matched nothing also
/// exits 0, which is why the proof is required.
#[cfg(all(not(miri), any(unix, windows)))]
fn run_marked_child(test: &str, env: &str, proofs: &[&str]) {
    let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            test,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(env, "1")
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    for proof in proofs {
        assert!(
            stdout.contains(proof),
            "the child test did not run ({proof}): {stdout}"
        );
    }
}

/// Unix: with a lock limit of zero the arena is refused at the lock, and a
/// desk wallet's arena runs unprotected and says why. The limit is lowered
/// in a child process, so no other test runs under it.
#[cfg(all(unix, not(miri)))]
#[test]
fn a_lock_the_limit_does_not_allow_is_refused() {
    run_marked_child(
        "tests::child_under_a_lock_limit_of_zero",
        ZERO_LIMIT_CHILD,
        &["test tests::child_under_a_lock_limit_of_zero ... ok"],
    );
}

#[cfg(all(unix, not(miri)))]
const ZERO_LIMIT_CHILD: &str = "SHEKYL_LOCKED_PAGES_ZERO_LIMIT_CHILD";

/// The child of `a_lock_the_limit_does_not_allow_is_refused`. Without its
/// parent's mark it does nothing: it is not a test of its own.
#[cfg(all(unix, not(miri)))]
#[test]
#[ignore = "the child process of the lock-limit test; run by its parent"]
#[allow(unsafe_code)]
fn child_under_a_lock_limit_of_zero() {
    if std::env::var_os(ZERO_LIMIT_CHILD).is_none() {
        return;
    }
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: sets this child process's own lock limit from a struct it
    // reads.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const zero) };
    assert_eq!(set, 0, "the child lowered its lock limit");
    assert_eq!(lock_limit(), LockLimit::Bytes(0));

    let plan = Plan::new().bytes::<32>(1);
    let Err(refused) = Arena::new(&plan, OnRefusal::Refuse) else {
        panic!(
            "the lock was not refused at a limit of zero: the test runs as root or with \
             CAP_IPC_LOCK, and proves nothing there"
        );
    };
    assert_eq!(refused.step, Step::Lock);
    assert!(refused.code.is_some(), "the system's code is kept");
    assert_eq!(refused.limit, LockLimit::Bytes(0));
    assert_eq!(refused.needed, page_size());

    let arena = kept(&plan, OnRefusal::RunUnlocked);
    match arena.protection() {
        Protection::Unprotected(why) => assert_eq!(why.step, Step::Lock),
        Protection::Protected => panic!("an arena past the lock limit reported protected"),
    }
    // It still admits units and hands out their slots.
    let slot = drawn::<32>(arena);
    assert_eq!(slot.as_array(), &[0u8; 32]);
}

/// Windows: the system's own account of the arena's pages. Each body page
/// is in the working set and locked; each guard page has no access.
#[cfg(all(windows, not(miri)))]
#[test]
#[allow(unsafe_code)]
fn windows_reports_the_body_locked_and_the_guards_inaccessible() {
    use windows_sys::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_NOACCESS, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // The dump step reads this process's error mode and the host's
    // `LocalDumps` policy, which a test binary does not control (the child
    // test below reads those back). Every step before it must hold.
    let arena = kept(&Plan::new().bytes::<4096>(2), OnRefusal::RunUnlocked);
    assert!(
        matches!(
            arena.protection(),
            Protection::Protected
                | Protection::Unprotected(Refusal {
                    step: Step::ExcludeFromDump,
                    dump: Some(_),
                    ..
                })
        ),
        "the working set, the lock and the registration hold: {:?}",
        arena.protection()
    );
    assert!(
        arena.working_set_margin().is_some(),
        "the minimum the arena raised from is kept"
    );
    let (first, last, page) = arena.mapping().guards();
    let body = arena.mapping().body();

    let protect = |at: *const u8| {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: asks about an address of this process and writes the
        // struct it is given.
        let written = unsafe {
            VirtualQuery(
                at.cast(),
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0, "VirtualQuery answered");
        info.Protect
    };
    assert_eq!(protect(core::ptr::without_provenance(first)), PAGE_NOACCESS);
    assert_eq!(protect(core::ptr::without_provenance(last)), PAGE_NOACCESS);
    assert_eq!(protect(body.as_ptr()), PAGE_READWRITE);

    let pages = arena.locked_len() / page;
    let mut infos: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = (0..pages)
        .map(|n| PSAPI_WORKING_SET_EX_INFORMATION {
            VirtualAddress: body.as_ptr().wrapping_add(n * page).cast(),
            ..Default::default()
        })
        .collect();
    let bytes = u32::try_from(size_of_val(infos.as_slice())).expect("a few pages");
    // SAFETY: asks about this process's own pages and writes the entries
    // it is given, `bytes` long.
    let ok = unsafe { QueryWorkingSetEx(GetCurrentProcess(), infos.as_mut_ptr().cast(), bytes) };
    assert_ne!(ok, 0, "QueryWorkingSetEx answered");
    for info in &infos {
        // SAFETY: every bit pattern of the union is a `usize`.
        let flags = unsafe { info.VirtualAttributes.Flags };
        assert_eq!(flags & 1, 1, "the page is in the working set");
        assert_eq!((flags >> 22) & 1, 1, "the page is locked");
    }
}

/// Windows: the dump step reads back the error mode `harden_process` sets
/// (`LS-Q5`). With the error mode cleared, the step fails as not hardened,
/// and the registration it still made is undone at the drop; once the
/// process hardens as `shekyl_process::start` does, the error mode no
/// longer fails it (the host's `LocalDumps` policy may; `dump_policy`'s
/// tests judge every policy). The modes are set in a child process, so no
/// other test runs under them.
#[cfg(all(windows, not(miri)))]
#[test]
fn windows_the_dump_step_reads_back_the_error_mode() {
    // The child prints the policy it read, which `--nocapture` puts inside
    // its own `... ok` line; that print and the result line are the proof
    // it ran.
    run_marked_child(
        "tests::child_under_error_modes",
        ERROR_MODE_CHILD,
        &[
            "hardened; this host's LocalDumps policy:",
            "test result: ok. 1 passed",
        ],
    );
}

#[cfg(all(windows, not(miri)))]
const ERROR_MODE_CHILD: &str = "SHEKYL_LOCKED_PAGES_ERROR_MODE_CHILD";

/// The child of `windows_the_dump_step_reads_back_the_error_mode`. Without
/// its parent's mark it does nothing: it is not a test of its own.
#[cfg(all(windows, not(miri)))]
#[test]
#[ignore = "the child process of the Windows error-mode test; run by its parent"]
#[allow(unsafe_code)]
fn child_under_error_modes() {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SetErrorMode};

    if std::env::var_os(ERROR_MODE_CHILD).is_none() {
        return;
    }
    // SAFETY: sets and reads this child process's own error mode.
    let cleared = unsafe {
        SetErrorMode(0);
        GetErrorMode()
    };
    assert_eq!(cleared, 0, "the child cleared its error mode");
    let not_hardened = Err(DumpCause::NotHardened { mode: 0 });
    assert_eq!(os::dump_decision(), not_hardened);
    let mut mapping = os::Mapping::map(1).expect("maps");
    let failure = mapping
        .keep_out_of_dumps()
        .expect_err("a process that is not hardened is refused at the dump step");
    assert_eq!(failure.step, Step::ExcludeFromDump);
    assert_eq!(Err(failure.dump.expect("the cause is kept")), not_hardened);
    drop(mapping);

    shekyl_process::harden::harden_process().expect("the child hardens");
    let decided = os::dump_decision();
    assert!(
        !matches!(decided, Err(DumpCause::NotHardened { .. })),
        "a hardened process read back as not hardened: {decided:?}"
    );
    println!("hardened; this host's LocalDumps policy: {decided:?}");
}

/// A refusal's message names what failed; for a crash-dump policy, the key
/// and the fix in the program's own subkey (`LS-Q5`).
#[test]
fn a_refusals_message_names_the_key_and_the_fix() {
    let program = "shekyld.exe";
    let key = r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";
    let refusal = |dump| Refusal {
        step: Step::ExcludeFromDump,
        code: None,
        limit: LockLimit::OwnToSet,
        needed: Some(4096),
        dump,
    };
    let fix = format!("Set DumpType to 1 (a minidump) in {key}\\{program}");
    let text = |refusal: Refusal| {
        let mut text = String::new();
        refusal.describe(&mut text, program).expect("writes");
        text
    };

    let global = text(refusal(Some(DumpCause::Captures {
        dump_type: 2,
        in_program_key: false,
    })));
    assert!(
        global.contains(&format!("{key} sets DumpType 2")),
        "{global}"
    );
    assert!(global.ends_with(&fix), "{global}");

    let own = text(refusal(Some(DumpCause::Captures {
        dump_type: 0,
        in_program_key: true,
    })));
    assert!(
        own.contains(&format!("{key}\\{program} sets DumpType 0")),
        "{own}"
    );
    assert!(own.ends_with(&fix), "{own}");

    // A key that cannot be opened: that key, and to make it readable,
    // nothing else (Rick, 2026-12-29).
    for (in_program_key, named) in [(false, key.to_owned()), (true, format!("{key}\\{program}"))] {
        let message = text(refusal(Some(DumpCause::KeyUnreadable {
            code: 5,
            in_program_key,
        })));
        assert_eq!(
            message,
            format!(
                "the crash-dump policy key {named} could not be opened (error 5). Make it readable"
            )
        );
    }

    // The global `DumpType` unreadable: the program's own overrides it, so
    // the fix is kept.
    let global_value = text(refusal(Some(DumpCause::ValueUnreadable {
        code: None,
        in_program_key: false,
    })));
    assert!(
        global_value.starts_with(&format!(
            "DumpType in the crash-dump policy key {key} could not be read (it is not a \
             four-byte REG_DWORD)"
        )),
        "{global_value}"
    );
    assert!(
        global_value.ends_with(&format!("as a REG_DWORD in {key}\\{program}")),
        "{global_value}"
    );

    // The program's own `DumpType` unreadable: only making it readable.
    let own_value = text(refusal(Some(DumpCause::ValueUnreadable {
        code: Some(13),
        in_program_key: true,
    })));
    assert_eq!(
        own_value,
        format!(
            "DumpType in the crash-dump policy key {key}\\{program} could not be read (error \
             13). Make it readable"
        )
    );

    let unnamed = text(refusal(Some(DumpCause::ProgramUnnamed)));
    assert_eq!(
        unnamed,
        format!(
            "this program's file name, which names its crash-dump policy key under {key}, \
             could not be read, so that policy could not be read"
        )
    );

    let unhardened = text(refusal(Some(DumpCause::NotHardened { mode: 0 })));
    assert!(unhardened.contains("error mode 0x0"), "{unhardened}");
    assert!(unhardened.contains("shekyl_process::start"), "{unhardened}");

    let lock = text(Refusal {
        step: Step::Lock,
        code: Some(12),
        limit: LockLimit::Bytes(0),
        needed: Some(4096),
        dump: None,
    });
    assert_eq!(
        lock,
        "the locked arena could not be set up: Lock failed (system code 12); lock limit \
         Bytes(0), 4096 bytes needed"
    );
}

/// macOS: the body is kept out of a core file only by a hard core limit of
/// zero, so an arena started with a core limit above zero reports itself
/// unprotected at that step, and one started at zero does not. The limits
/// are set in a child process, so no other test runs under them.
#[cfg(all(target_os = "macos", not(miri)))]
#[test]
fn macos_a_core_limit_above_zero_is_unprotected() {
    run_marked_child(
        "tests::child_under_core_limits",
        CORE_LIMIT_CHILD,
        &["test tests::child_under_core_limits ... ok"],
    );
}

#[cfg(all(target_os = "macos", not(miri)))]
const CORE_LIMIT_CHILD: &str = "SHEKYL_LOCKED_PAGES_CORE_LIMIT_CHILD";

/// The child of `macos_a_core_limit_above_zero_is_unprotected`. Without its
/// parent's mark it does nothing: it is not a test of its own.
#[cfg(all(target_os = "macos", not(miri)))]
#[test]
#[ignore = "the child process of the macOS core-limit test; run by its parent"]
#[allow(unsafe_code)]
fn child_under_core_limits() {
    if std::env::var_os(CORE_LIMIT_CHILD).is_none() {
        return;
    }
    let set = |soft: libc::rlim_t, hard: libc::rlim_t| {
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        // SAFETY: sets this child process's own core limit from a struct it
        // reads.
        let set = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) };
        assert_eq!(set, 0, "the child set its core limit");
    };
    // The dump step itself, on a mapping of its own: the arena records only
    // the first step that fails, and on this host the lock may fail first.
    let dump_step = || {
        let mut mapping = os::Mapping::map(1).expect("maps");
        mapping.keep_out_of_dumps().map_err(|failure| failure.step)
    };
    let plan = Plan::new().bytes::<32>(1);

    // A soft limit of zero under a hard limit above it can be raised again.
    set(0, 1 << 20);
    assert_eq!(dump_step(), Err(Step::ExcludeFromDump));
    assert!(
        matches!(
            kept(&plan, OnRefusal::RunUnlocked).protection(),
            Protection::Unprotected(_)
        ),
        "an arena with a hard core limit above zero reported protected"
    );

    // Soft and hard at zero, as `harden_process` sets them.
    set(0, 0);
    assert_eq!(dump_step(), Ok(()));
}

/// The production `start` under `Refuse`, every service's choice, gives no
/// `Unprotected` capability. A process starts once, so it runs in a child.
#[cfg(all(not(miri), any(unix, windows)))]
#[test]
fn a_refusing_start_gives_no_unprotected_capability() {
    run_marked_child(
        "tests::child_started_refusing",
        REFUSING_CHILD,
        &["test tests::child_started_refusing ... ok"],
    );
}

#[cfg(all(not(miri), any(unix, windows)))]
const REFUSING_CHILD: &str = "SHEKYL_LOCKED_PAGES_REFUSING_CHILD";

/// The child of `a_refusing_start_gives_no_unprotected_capability`.
/// Without its parent's mark it does nothing: it is not a test of its own.
#[cfg(all(not(miri), any(unix, windows)))]
#[test]
#[ignore = "the child process of the refusing-start test; run by its parent"]
#[allow(unsafe_code)]
fn child_started_refusing() {
    if std::env::var_os(REFUSING_CHILD).is_none() {
        return;
    }
    // A service is hardened before its arena starts: on macOS the dump step
    // holds only under a hard core limit of zero, and on Windows only once
    // the error mode reads back hardened.
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: sets this child process's own core limit from a struct it
        // reads.
        let set = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) };
        assert_eq!(set, 0, "the child lowered its core limit");
    }
    #[cfg(windows)]
    shekyl_process::harden::harden_process().expect("the child hardens");
    // A plan this small locks under any limit a test host sets; a host
    // that refuses even this is reported as the refusal it is.
    match start(&Plan::new().need(&TOY_UNIT, 1), OnRefusal::Refuse) {
        Ok(started) => {
            assert!(started.unprotected().is_none(), "Refuse gives none");
            let mut reservation = started.arena().reserve(&TOY_UNIT).expect("room");
            drop(HeapSecret::<32>::zeroed_in(&mut reservation));
        }
        // Windows: the dump step also reads the host's `LocalDumps` policy,
        // which a test does not control. A policy that captures the arena
        // refuses the start, and a refused start gives no capability either.
        #[cfg(windows)]
        Err(StartError::Refused(refusal))
            if refusal.step == Step::ExcludeFromDump
                && !matches!(refusal.dump, None | Some(DumpCause::NotHardened { .. })) =>
        {
            println!("this host's LocalDumps policy refused the start: {refusal}");
        }
        Err(StartError::Refused(refusal)) => {
            panic!("the host refused a one-page arena: {refusal}")
        }
        Err(StartError::AlreadyStarted) => panic!("the child started twice"),
    }
}
