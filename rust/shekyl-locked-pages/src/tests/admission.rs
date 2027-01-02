// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reservations, needs and handles (`LS-Q11`, `LS-Q12`).

use std::sync::atomic::{AtomicUsize, Ordering};

use zeroize::Zeroize;

use super::*;

#[test]
fn a_plan_rounds_lengths_to_the_slot_alignment_and_runs_to_pages() {
    let plan = one_unit(
        Need::new("rounded lengths")
            .bytes::<32>(3)
            .bytes::<20>(2) // 20 rounds to 32: one count of 5
            .bytes::<2400>(1)
            .bytes::<64>(0), // a count of zero takes no run
    );
    let layout = plan.layout(4096).expect("fits");
    let runs: Vec<(usize, usize, usize)> = layout
        .runs
        .iter()
        .map(|run| (run.stride.get(), run.offset, run.count.as_usize()))
        .collect();
    assert_eq!(runs, vec![(32, 0, 5), (2400, 4096, 1)]);
    assert_eq!(layout.body_len, 8192);
}

#[test]
fn a_plan_too_long_to_map_is_refused_not_wrapped() {
    let plan = one_unit(Need::new("too long").bytes::<4096>(usize::MAX));
    assert!(plan.layout(4096).is_none());
    assert!(plan.locked_len().is_none());
    let refused = Arena::new(&plan, OnRefusal::RunUnlocked).expect_err("cannot map");
    assert_eq!(refused.step, Step::Map);
    assert_eq!(refused.code, None);
    assert_eq!(refused.needed, None);

    // A slot index is a `u32`.
    let past_index = usize::try_from(u64::from(u32::MAX) + 1).expect("64-bit");
    let plan = one_unit(Need::new("past a slot index").bytes::<16>(past_index));
    assert!(plan.layout(4096).is_none());

    // A step of zero is not a length to round to, and a length that does
    // not fit a layout is not a stride.
    assert_eq!(os::round_up(8, 0), None);
    assert!(Stride::of(usize::MAX).is_none());
    // Rounding does not overflow for these, so each is refused by what a
    // slot must be: not empty, and no longer than `isize::MAX`, as
    // `Layout` requires. The largest multiple of 16 that fits is a stride.
    let isize_max = usize::MAX >> 1;
    assert!(Stride::of(0).is_none());
    assert!(Stride::of(isize_max + 1).is_none());
    assert!(Stride::of(isize_max).is_none());
    assert_eq!(
        Stride::of(isize_max - 15).map(Stride::get),
        Some(isize_max - 15)
    );
}

#[test]
fn a_need_sums_each_length_once_and_a_plan_counts_it_per_unit() {
    assert_eq!(TOY_UNIT.unit(), "a toy unit");
    assert_eq!(TOY_UNIT.slots(), 4);
    let strides: Vec<(usize, usize)> = TOY_UNIT
        .by_stride()
        .iter()
        .map(|(stride, count)| (stride.get(), *count))
        .collect();
    assert_eq!(strides, vec![(32, 3), (48, 1)]);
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
    let plan = one_unit(Need::new("a fixed slot").bytes::<32>(1)).need(&TOY_UNIT, 3);
    assert_eq!(
        plan,
        one_unit(
            Need::new("the same slots")
                .bytes::<32>(10)
                .values::<Forty>(3)
        )
    );

    // A count past `usize` saturates, and the plan is then refused.
    let plan = Plan::new().need(&TOY_UNIT, usize::MAX);
    assert!(plan.layout(4096).is_none());
}

#[test]
fn a_slot_starts_zero_and_is_wiped_when_dropped() {
    let arena = kept(
        &one_unit(Need::new("one slot").bytes::<32>(1)),
        OnRefusal::RunUnlocked,
    );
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
    let arena = kept(
        &one_unit(Need::new("one slot").bytes::<32>(1)),
        OnRefusal::RunUnlocked,
    );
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
    let arena = kept(
        &one_unit(Need::new("two 64-byte slots").bytes::<64>(2)),
        OnRefusal::RunUnlocked,
    );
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
        &one_unit(
            Need::new("four and a forty")
                .bytes::<32>(4)
                .values::<Forty>(1),
        ),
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
        &one_unit(Need::new("every slot").bytes::<48>(100).bytes::<16>(300)),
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
    let arena = kept(
        &one_unit(Need::new("a counted value").values::<Counted>(1)),
        OnRefusal::RunUnlocked,
    );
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
        &one_unit(Need::new("a receipt signer").values::<Option<[u8; 64]>>(1)),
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
    let arena = kept(
        &one_unit(Need::new("eight slots").bytes::<32>(8)),
        OnRefusal::RunUnlocked,
    );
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
    let arena = kept(
        &one_unit(Need::new("two 32-byte slots").bytes::<32>(2)),
        OnRefusal::RunUnlocked,
    );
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
        &one_unit(Need::new("two shown").bytes::<16>(1).values::<[u8; 16]>(1)),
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
