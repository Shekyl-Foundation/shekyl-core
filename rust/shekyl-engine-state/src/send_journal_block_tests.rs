// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for the send-journal block.
//!
//! A `#[path]` child of `send_journal_block::tests`, so `use super::*`
//! reaches the block's private items and the workflow file stays the
//! production module.

use super::*;
use crate::group_payee::tests::group;

fn unseen(origin: WatchOrigin) -> SendState {
    SendState::OutOfView { origin }
}

fn sample_record(state: SendState, lock_baseline: Option<u64>) -> SendRecord {
    SendRecord {
        signer: crate::KeySet::Principal,
        dispatched_at_height: BlockHeight::from_raw(42),
        reference_height: BlockHeight::from_raw(42),
        fee: 700,
        recipients: vec![SendRecipient {
            destination: SendDestination::Address("shekyl1example".to_owned()),
            amount: 7_000,
            rid: None,
        }],
        change_amount: 22_300,
        inputs: vec![SendInputRef {
            gindex: 11,
            amount: 30_000,
        }],
        lock_baseline,
        state,
        tx_bytes: None,
    }
}

/// State-set predicates are the single owner of retention / lock /
/// abandonability membership — keep them aligned with the design
/// tables (I-2 retention vs F14 lock re-application vs P3-4 edge
/// sources).
#[test]
fn send_state_set_predicates() {
    assert!(SendState::Dispatched.holds_tx_key_retention());
    assert!(SendState::PresumedDead.holds_tx_key_retention());
    assert!(SendState::Abandoned.holds_tx_key_retention());
    assert!(
        unseen(WatchOrigin::Dispatched).holds_tx_key_retention(),
        "a send that may have confirmed keeps its key for the proof"
    );
    assert!(unseen(WatchOrigin::Abandoned).holds_tx_key_retention());
    assert!(!SendState::Confirmed {
        height: BlockHeight::from_raw(1)
    }
    .holds_tx_key_retention());
    assert!(!SendState::TerminalRejected.holds_tx_key_retention());

    assert!(SendState::Dispatched.locks_carried_inputs());
    assert!(SendState::Abandoned.locks_carried_inputs());
    assert!(
        !SendState::PresumedDead.locks_carried_inputs(),
        "PresumedDead holds retention but never re-places locks"
    );
    assert!(
        !unseen(WatchOrigin::Dispatched).locks_carried_inputs(),
        "inputs the wallet cannot see cannot be selected, so nothing is held"
    );
    assert!(!unseen(WatchOrigin::Abandoned).locks_carried_inputs());
    assert!(!SendState::Confirmed {
        height: BlockHeight::from_raw(1)
    }
    .locks_carried_inputs());

    assert!(SendState::Dispatched.is_abandonable());
    assert!(SendState::PresumedDead.is_abandonable());
    assert!(unseen(WatchOrigin::Dispatched).is_abandonable());
    assert!(
        !unseen(WatchOrigin::Abandoned).is_abandonable(),
        "the user's decision is already the origin"
    );
    assert!(!SendState::Abandoned.is_abandonable());
    assert!(!SendState::Confirmed {
        height: BlockHeight::from_raw(1)
    }
    .is_abandonable());
    assert!(!SendState::TerminalRejected.is_abandonable());
}

/// Round-trip through postcard preserves every field of every state.
#[test]
fn postcard_round_trips_all_states() {
    for (i, state) in [
        SendState::Dispatched,
        SendState::Confirmed {
            height: BlockHeight::from_raw(99),
        },
        SendState::TerminalRejected,
        SendState::PresumedDead,
        SendState::Abandoned,
        unseen(WatchOrigin::Dispatched),
        unseen(WatchOrigin::Abandoned),
    ]
    .into_iter()
    .enumerate()
    {
        let key = u8::try_from(i).expect("seven states fit in u8");
        let mut block = SendJournalBlock::empty();
        block.rows.insert([key; 32], sample_record(state, Some(43)));
        let bytes = postcard::to_allocvec(&block).expect("serialize");
        let back: SendJournalBlock = postcard::from_bytes(&bytes).expect("deserialize");
        assert_eq!(back, block);
    }
}

/// Discriminant-stability KAT — the concrete form of the A4
/// clause-(2) append-only pin. postcard encodes enum variants by
/// declaration index (varint); these bytes are the on-disk promise
/// that existing variants never move. Appending a new variant after
/// the tail leaves every pinned encoding untouched; a KAT failure
/// here means a reorder/removal — a broken promise, not a snapshot
/// to refresh.
#[test]
fn send_state_discriminants_are_pinned() {
    let pins: [(SendState, &[u8]); 7] = [
        (SendState::Dispatched, &[0]),
        // variant index 1, then height 99 as a varint
        (
            SendState::Confirmed {
                height: BlockHeight::from_raw(99),
            },
            &[1, 99],
        ),
        (SendState::TerminalRejected, &[2]),
        (SendState::PresumedDead, &[3]),
        // PR-SJ-3: appended after the v1 tail — the four pins above
        // are byte-identical to their v1 encodings, which is the
        // append-only promise this KAT exists to keep.
        (SendState::Abandoned, &[4]),
        // The second append, version 10: discriminant 5, then the origin.
        // The five pins above did not move.
        (unseen(WatchOrigin::Dispatched), &[5, 0]),
        (unseen(WatchOrigin::Abandoned), &[5, 1]),
    ];
    for (state, expected) in pins {
        let bytes = postcard::to_allocvec(&state).expect("serialize");
        assert_eq!(
            bytes.as_slice(),
            expected,
            "SendState discriminant moved for {state:?} — append-only violated"
        );
    }
}

/// Discriminant-stability KAT for [`SendDestination`], the same
/// append-only promise as the `SendState` pins above: a new kind of
/// destination appends after `OwnPersonaFunding`, and these bytes
/// never move.
#[test]
fn send_destination_discriminants_are_pinned() {
    // variant index 2, then the fingerprint's 32 bytes with no length
    // prefix (a fixed-size array)
    let fingerprint = GroupFingerprint::of(&group(0x21));
    let group_pin: Vec<u8> = std::iter::once(2)
        .chain(fingerprint.as_bytes().iter().copied())
        .collect();
    let pins: [(SendDestination, &[u8]); 3] = [
        // variant index 0, then the string's varint length and bytes
        (
            SendDestination::Address("ab".to_owned()),
            &[0, 2, b'a', b'b'],
        ),
        (SendDestination::OwnPersonaFunding, &[1]),
        (SendDestination::Group(fingerprint), &group_pin),
    ];
    for (destination, expected) in pins {
        let bytes = postcard::to_allocvec(&destination).expect("serialize");
        assert_eq!(
            bytes.as_slice(),
            expected,
            "SendDestination discriminant moved for {destination:?} — append-only violated"
        );
    }
}

fn group_row(fingerprint: GroupFingerprint) -> SendRecord {
    let mut row = sample_record(SendState::Dispatched, None);
    row.recipients[0].destination = SendDestination::Group(fingerprint);
    row
}

/// A group is stored once however many sends pay it, and stays while a
/// row pays it: undoing one of two sends to it keeps it, undoing the
/// last drops it.
#[test]
fn a_group_is_stored_once_and_kept_while_a_row_pays_it() {
    let address = group(0x21);
    let mut block = SendJournalBlock::empty();
    let first = block.store_group_payee(&address);
    let second = block.store_group_payee(&address);
    assert_eq!(first, second);
    assert_eq!(block.group_payees().count(), 1);
    assert_eq!(
        block
            .group_address(&first)
            .expect("stored")
            .address()
            .expect("parses"),
        address
    );

    block.rows.insert([1; 32], group_row(first));
    block.rows.insert([2; 32], group_row(first));
    block.undo_dispatch(&[1; 32]);
    assert!(block.group_address(&first).is_some(), "a row still pays it");
    block.undo_dispatch(&[2; 32]);
    assert!(block.group_address(&first).is_none(), "no row pays it");
}

/// A v1 block with no rows deserializes from its minimal encoding —
/// the forward-compat floor old files rest on.
#[test]
fn empty_block_round_trips() {
    let block = SendJournalBlock::empty();
    let bytes = postcard::to_allocvec(&block).expect("serialize");
    let back: SendJournalBlock = postcard::from_bytes(&bytes).expect("deserialize");
    assert_eq!(back.block_version, SEND_JOURNAL_BLOCK_VERSION);
    assert!(back.rows.is_empty());
}

/// Dispatch birth records the exact remainder as change; baseline
/// starts unset so re-derivation stays off until an accepting verdict.
#[test]
fn record_dispatched_computes_change_and_starts_unlocked() {
    let mut block = SendJournalBlock::empty();
    let txid = [7u8; 32];
    block.record_dispatched(
        txid,
        crate::DispatchHeights {
            dispatched_at: BlockHeight::from_raw(42),
            reference: BlockHeight::from_raw(42),
        },
        700,
        vec![SendRecipient {
            destination: SendDestination::Address("shekyl1example".to_owned()),
            amount: 7_000,
            rid: None,
        }],
        crate::SentInputs {
            signer: crate::KeySet::Principal,
            refs: vec![SendInputRef {
                gindex: 11,
                amount: 30_000,
            }],
        },
        vec![0xAA],
    );
    let row = &block.rows[&txid];
    assert_eq!(row.change_amount, 22_300);
    assert_eq!(row.lock_baseline, None);
    assert_eq!(row.state, SendState::Dispatched);
    assert!(block.stamp_lock_baseline(&txid, 43));
    assert_eq!(block.rows[&txid].lock_baseline, Some(43));
    block.mark_presumed_dead(&txid);
    assert_eq!(block.rows[&txid].state, SendState::PresumedDead);
    assert_eq!(block.rows[&txid].lock_baseline, None);
    // PresumedDead is terminal for the release path; a late confirm
    // un-presumes via the reconciler, not by re-stamping here.
    block.mark_presumed_dead(&txid);
    assert_eq!(
        block.rows[&txid].state,
        SendState::PresumedDead,
        "mark_presumed_dead is a no-op once already released"
    );
    // Re-birth path: undo removes; a later dispatch inserts fresh.
    block.undo_dispatch(&txid);
    assert!(!block.rows.contains_key(&txid));
    assert!(!block.stamp_lock_baseline(&txid, 1));
}

/// The out-of-view edge moves a `Dispatched` row and an `Abandoned` row,
/// and releases the lock. The user's word becomes the origin. A row that
/// already has evidence keeps it, and a row already out of view is left
/// as it is. Red edit: let the edge move `PresumedDead`, and a send the
/// wallet saw superseded reads as "may have paid".
#[test]
fn mark_out_of_view_records_where_the_send_left_from() {
    let mut block = SendJournalBlock::empty();
    let confirmed = SendState::Confirmed {
        height: BlockHeight::from_raw(50),
    };
    for (key, state, baseline) in [
        (1u8, SendState::Dispatched, Some(43)),
        (2, SendState::Abandoned, Some(43)),
        (3, SendState::PresumedDead, None),
        (4, SendState::TerminalRejected, None),
        (5, confirmed, Some(43)),
        (6, unseen(WatchOrigin::Dispatched), None),
        (7, unseen(WatchOrigin::Abandoned), None),
    ] {
        block.rows.insert([key; 32], sample_record(state, baseline));
        block.mark_out_of_view(&[key; 32]);
    }
    assert_eq!(block.rows[&[1; 32]].state, unseen(WatchOrigin::Dispatched));
    assert_eq!(block.rows[&[1; 32]].lock_baseline, None);
    assert_eq!(block.rows[&[2; 32]].state, unseen(WatchOrigin::Abandoned));
    assert_eq!(
        block.rows[&[2; 32]].lock_baseline, None,
        "an abandoned send whose inputs left view holds nothing"
    );
    assert_eq!(block.rows[&[3; 32]].state, SendState::PresumedDead);
    assert_eq!(block.rows[&[4; 32]].state, SendState::TerminalRejected);
    assert_eq!(block.rows[&[5; 32]].state, confirmed);
    assert_eq!(block.rows[&[5; 32]].lock_baseline, Some(43));
    assert_eq!(block.rows[&[6; 32]].state, unseen(WatchOrigin::Dispatched));
    assert_eq!(block.rows[&[7; 32]].state, unseen(WatchOrigin::Abandoned));
    assert!(block.spend_locks().is_empty(), "no row here holds a coin");
    // An unknown txid is a no-op.
    block.mark_out_of_view(&[9; 32]);
    assert!(!block.rows.contains_key(&[9; 32]));
}

/// The evidence edge does not rename an out-of-view row either: the
/// wallet has no evidence about it. Red edit: add `OutOfView` to the
/// `Dispatched` arm of `mark_presumed_dead`.
#[test]
fn mark_presumed_dead_leaves_an_out_of_view_row() {
    let mut block = SendJournalBlock::empty();
    for (key, origin) in [(1u8, WatchOrigin::Dispatched), (2, WatchOrigin::Abandoned)] {
        block
            .rows
            .insert([key; 32], sample_record(unseen(origin), None));
        block.mark_presumed_dead(&[key; 32]);
        assert_eq!(block.rows[&[key; 32]].state, unseen(origin));
    }
}

/// The P3-4 abandon edge: applies from `Dispatched` and
/// `PresumedDead`, records an out-of-view send's decision as its
/// origin, is idempotent once that decision is recorded, refuses
/// terminal states, and **retains** the lock baseline of a send the
/// wallet can still see (the carried-input locks outlive the user's
/// abandon until confirmed-absent evidence releases them).
#[test]
fn mark_abandoned_edges_and_idempotency() {
    let mut block = SendJournalBlock::empty();
    assert_eq!(block.mark_abandoned(&[9u8; 32]), AbandonEdge::NotFound);

    // From Dispatched, baseline retained.
    let dispatched = [1u8; 32];
    block
        .rows
        .insert(dispatched, sample_record(SendState::Dispatched, Some(43)));
    assert_eq!(
        block.mark_abandoned(&dispatched),
        AbandonEdge::Applied {
            previous: SendState::Dispatched,
            locked: false,
        }
    );
    assert_eq!(block.rows[&dispatched].state, SendState::Abandoned);
    assert_eq!(
        block.rows[&dispatched].lock_baseline,
        Some(43),
        "abandon retains the baseline — locks release on evidence, not intent"
    );
    assert_eq!(
        block.mark_abandoned(&dispatched),
        AbandonEdge::AlreadyAbandoned,
        "second abandon is an idempotent no-op (SJ-DQ-8)"
    );

    // From PresumedDead (the watchdog already cleared the baseline).
    let dead = [2u8; 32];
    block
        .rows
        .insert(dead, sample_record(SendState::PresumedDead, None));
    assert_eq!(
        block.mark_abandoned(&dead),
        AbandonEdge::Applied {
            previous: SendState::PresumedDead,
            locked: false,
        }
    );
    assert_eq!(block.rows[&dead].state, SendState::Abandoned);
    assert_eq!(
        block.rows[&dead].lock_baseline, None,
        "a released send is not locked again by its abandon"
    );

    // From Dispatched with no baseline: a send still in its round trip. The
    // abandon locks it at its dispatch height, so the journal holds its
    // inputs whatever the round trip ends in. Red edit: drop the stamp from
    // the abandon edge, and the row is abandoned unlocked.
    let unverdicted = [5u8; 32];
    block
        .rows
        .insert(unverdicted, sample_record(SendState::Dispatched, None));
    assert_eq!(
        block.mark_abandoned(&unverdicted),
        AbandonEdge::Applied {
            previous: SendState::Dispatched,
            locked: true,
        }
    );
    let row = &block.rows[&unverdicted];
    assert_eq!(row.state, SendState::Abandoned);
    assert_eq!(
        row.lock_baseline,
        Some(row.dispatched_at_height.to_raw()),
        "locked at its own dispatch height"
    );

    // Out of view: the decision is the origin, and the wire stays
    // unwatched. A second abandon is the same no-op as a bare one.
    let unseen_row = [6u8; 32];
    block.rows.insert(
        unseen_row,
        sample_record(unseen(WatchOrigin::Dispatched), None),
    );
    assert_eq!(
        block.mark_abandoned(&unseen_row),
        AbandonEdge::Applied {
            previous: unseen(WatchOrigin::Dispatched),
            locked: false,
        }
    );
    assert_eq!(
        block.rows[&unseen_row].state,
        unseen(WatchOrigin::Abandoned)
    );
    assert_eq!(
        block.mark_abandoned(&unseen_row),
        AbandonEdge::AlreadyAbandoned
    );

    // Terminal states refuse.
    let confirmed = [3u8; 32];
    block.rows.insert(
        confirmed,
        sample_record(
            SendState::Confirmed {
                height: BlockHeight::from_raw(99),
            },
            None,
        ),
    );
    assert_eq!(
        block.mark_abandoned(&confirmed),
        AbandonEdge::Forbidden {
            state: SendState::Confirmed {
                height: BlockHeight::from_raw(99)
            }
        }
    );
    let rejected = [4u8; 32];
    block
        .rows
        .insert(rejected, sample_record(SendState::TerminalRejected, None));
    assert_eq!(
        block.mark_abandoned(&rejected),
        AbandonEdge::Forbidden {
            state: SendState::TerminalRejected
        }
    );
}

/// The derived F14 lock set contains exactly the carried inputs of
/// baseline-stamped rows in re-application states: `Dispatched` and
/// `Abandoned` lock; `PresumedDead` (released — baseline `None` by
/// construction, planted here to prove the state predicate alone
/// also excludes), `Confirmed`, `TerminalRejected`, and un-stamped
/// rows do not.
#[test]
fn derive_in_flight_spend_locks_covers_exactly_the_locking_set() {
    let mut block = SendJournalBlock::empty();
    let dispatched = [1u8; 32];
    let abandoned = [2u8; 32];
    for (txid, state, baseline, gindex) in [
        (dispatched, SendState::Dispatched, Some(25), 100),
        (abandoned, SendState::Abandoned, Some(30), 101),
        ([3u8; 32], SendState::PresumedDead, Some(35), 102),
        ([7u8; 32], unseen(WatchOrigin::Dispatched), Some(35), 106),
        (
            [4u8; 32],
            SendState::Confirmed {
                height: BlockHeight::from_raw(40),
            },
            Some(20),
            103,
        ),
        ([5u8; 32], SendState::TerminalRejected, Some(20), 104),
        ([6u8; 32], SendState::Dispatched, None, 105), // pre-verdict
    ] {
        let mut record = sample_record(state, baseline);
        record.inputs = vec![SendInputRef { gindex, amount: 1 }];
        block.rows.insert(txid, record);
    }

    let locks = block.spend_locks();
    assert_eq!(
        locks.len(),
        2,
        "exactly the baseline-stamped re-application rows lock"
    );
    for (gindex, txid, baseline) in [(100, dispatched, 25), (101, abandoned, 30)] {
        let lock = locks
            .get(shekyl_types::GlobalOutputIndex::from_raw(gindex))
            .unwrap_or_else(|| panic!("gindex {gindex} must be locked"));
        assert_eq!(lock.tx_hash.to_bytes(), txid);
        assert_eq!(
            lock.accepted_at_height,
            shekyl_types::BlockHeight::from_raw(baseline)
        );
    }
}

/// Derivation is deterministic and pure: two calls over the same
/// block yield identical maps, and a multi-input row locks each of
/// its carried inputs under its own txid.
#[test]
fn derive_in_flight_spend_locks_is_deterministic_and_covers_all_inputs() {
    let mut block = SendJournalBlock::empty();
    let txid = [7u8; 32];
    let mut record = sample_record(SendState::Dispatched, Some(50));
    record.inputs = vec![
        SendInputRef {
            gindex: 200,
            amount: 1,
        },
        SendInputRef {
            gindex: 201,
            amount: 2,
        },
    ];
    block.rows.insert(txid, record);

    let a = block.spend_locks();
    let b = block.spend_locks();
    assert_eq!(a, b, "derivation is pure");
    assert_eq!(a.len(), 2);
    for g in [200, 201] {
        let lock = a
            .get(shekyl_types::GlobalOutputIndex::from_raw(g))
            .unwrap_or_else(|| panic!("gindex {g} must be locked"));
        assert_eq!(lock.tx_hash.to_bytes(), txid);
        assert_eq!(
            lock.accepted_at_height,
            shekyl_types::BlockHeight::from_raw(50)
        );
    }
}

/// The watchdog's confirmed-absent release on an `Abandoned` row
/// clears the baseline (so the reconciler never re-locks released
/// inputs) but never overwrites the user-authored display state.
#[test]
fn presumed_dead_release_clears_abandoned_baseline_keeps_state() {
    let mut block = SendJournalBlock::empty();
    let txid = [5u8; 32];
    block
        .rows
        .insert(txid, sample_record(SendState::Abandoned, Some(43)));
    block.mark_presumed_dead(&txid);
    assert_eq!(block.rows[&txid].state, SendState::Abandoned);
    assert_eq!(block.rows[&txid].lock_baseline, None);
}

#[test]
fn mark_terminal_rejected_keeps_the_row() {
    let mut block = SendJournalBlock::empty();
    let txid = [8u8; 32];
    block.record_dispatched(
        txid,
        crate::DispatchHeights {
            dispatched_at: BlockHeight::from_raw(1),
            reference: BlockHeight::from_raw(1),
        },
        0,
        Vec::new(),
        crate::SentInputs {
            signer: crate::KeySet::Principal,
            refs: vec![SendInputRef {
                gindex: 1,
                amount: 0,
            }],
        },
        vec![0xAA],
    );
    block.mark_terminal_rejected(&txid);
    assert_eq!(block.rows[&txid].state, SendState::TerminalRejected);
    assert!(block.rows.contains_key(&txid));
    // Refused and never relayed: the saved bytes go with the verdict.
    assert_eq!(block.tx_bytes(&txid), None);
}

/// The row is born holding the exact bytes that leave for the daemon.
#[test]
fn record_dispatched_keeps_the_signed_bytes() {
    let mut block = SendJournalBlock::empty();
    let txid = [9u8; 32];
    block.record_dispatched(
        txid,
        crate::DispatchHeights {
            dispatched_at: BlockHeight::from_raw(3),
            reference: BlockHeight::from_raw(3),
        },
        0,
        Vec::new(),
        crate::SentInputs {
            signer: crate::KeySet::Principal,
            refs: Vec::new(),
        },
        vec![1, 2, 3],
    );
    assert_eq!(block.tx_bytes(&txid), Some(&[1u8, 2, 3][..]));
    assert_eq!(block.tx_bytes(&[0u8; 32]), None);
}

/// A `Dispatched` row with no verdict (the process ended between the
/// dispatch save and the verdict) is locked at its dispatch height;
/// rows that already carry a baseline, and rows in any other state,
/// are untouched.
#[test]
fn lock_unverdicted_dispatches_locks_only_baseline_less_dispatches() {
    let mut block = SendJournalBlock::empty();
    let mut unverdicted = sample_record(SendState::Dispatched, None);
    unverdicted.dispatched_at_height = BlockHeight::from_raw(17);
    block.rows.insert([1; 32], unverdicted);
    block
        .rows
        .insert([2; 32], sample_record(SendState::Dispatched, Some(30)));
    block
        .rows
        .insert([3; 32], sample_record(SendState::PresumedDead, None));
    block
        .rows
        .insert([4; 32], sample_record(SendState::Abandoned, None));

    assert_eq!(block.lock_unverdicted_dispatches(), 1);
    assert_eq!(block.rows[&[1; 32]].lock_baseline, Some(17));
    assert_eq!(block.rows[&[2; 32]].lock_baseline, Some(30));
    assert_eq!(block.rows[&[3; 32]].lock_baseline, None);
    assert_eq!(block.rows[&[4; 32]].lock_baseline, None);
    // The stamped row's inputs are now locked.
    assert!(block
        .spend_locks()
        .contains(shekyl_types::GlobalOutputIndex::from_raw(11)));
    // Idempotent: a second open stamps nothing.
    assert_eq!(block.lock_unverdicted_dispatches(), 0);
}

/// Pruning reads the row's state. A dispatched row with no baseline
/// (verdict pending) keeps its bytes, as does an abandoned one, an
/// out-of-view one (the coins can return, and the bytes are what the
/// machine offers then), and a confirmation shallower than the reorg
/// margin.
#[test]
fn prune_settled_tx_bytes_follows_row_state() {
    let with_bytes = |state, baseline| {
        let mut row = sample_record(state, baseline);
        row.tx_bytes = Some(vec![0xBB]);
        row
    };
    let mut block = SendJournalBlock::empty();
    block
        .rows
        .insert([1; 32], with_bytes(SendState::Dispatched, None));
    block
        .rows
        .insert([2; 32], with_bytes(SendState::Dispatched, Some(5)));
    block
        .rows
        .insert([3; 32], with_bytes(SendState::Abandoned, Some(5)));
    block.rows.insert(
        [4; 32],
        with_bytes(
            SendState::Confirmed {
                height: BlockHeight::from_raw(95),
            },
            Some(5),
        ),
    );
    block.rows.insert(
        [5; 32],
        with_bytes(
            SendState::Confirmed {
                height: BlockHeight::from_raw(90),
            },
            Some(5),
        ),
    );
    block
        .rows
        .insert([6; 32], with_bytes(SendState::PresumedDead, None));
    block
        .rows
        .insert([7; 32], with_bytes(SendState::TerminalRejected, None));
    block
        .rows
        .insert([8; 32], with_bytes(unseen(WatchOrigin::Dispatched), None));

    // Synced at 100, margin 10: the row confirmed at 90 is 10 deep
    // (settled), the one at 95 is 5 deep (a reorg can still undo it).
    let dropped = block.prune_settled_tx_bytes(BlockHeight::from_raw(100), 10);
    assert_eq!(dropped, 3);
    for kept in [[1; 32], [2; 32], [3; 32], [4; 32], [8; 32]] {
        assert!(block.tx_bytes(&kept).is_some(), "{:?} kept", kept[0]);
    }
    for gone in [[5; 32], [6; 32], [7; 32]] {
        assert!(block.tx_bytes(&gone).is_none(), "{:?} dropped", gone[0]);
    }
}

/// The return edge restores the origin, and only an out-of-view row.
/// Present coins lock at the dispatch height. A foreign spend is
/// evidence for a dispatched origin and only clears the lock of an
/// abandoned one. Red edit: ignore `origin` and always restore
/// `Dispatched`, and a send the user gave up comes back in flight.
#[test]
fn note_inputs_visible_restores_the_origin() {
    let mut block = SendJournalBlock::empty();
    let plant = |block: &mut SendJournalBlock, key: u8, origin| {
        block
            .rows
            .insert([key; 32], sample_record(unseen(origin), None));
    };
    plant(&mut block, 1, WatchOrigin::Dispatched);
    plant(&mut block, 2, WatchOrigin::Dispatched);
    plant(&mut block, 3, WatchOrigin::Abandoned);
    plant(&mut block, 4, WatchOrigin::Abandoned);
    block
        .rows
        .insert([5; 32], sample_record(SendState::Dispatched, Some(43)));

    block.note_inputs_visible(&[1; 32], CoinsReturn::Present);
    block.note_inputs_visible(&[2; 32], CoinsReturn::SpentElsewhere);
    block.note_inputs_visible(&[3; 32], CoinsReturn::Present);
    block.note_inputs_visible(&[4; 32], CoinsReturn::SpentElsewhere);
    block.note_inputs_visible(&[5; 32], CoinsReturn::Present);
    block.note_inputs_visible(&[9; 32], CoinsReturn::SpentElsewhere);

    let dispatch_height = block.rows[&[1; 32]].dispatched_at_height.to_raw();
    assert_eq!(block.rows[&[1; 32]].state, SendState::Dispatched);
    assert_eq!(block.rows[&[1; 32]].lock_baseline, Some(dispatch_height));
    assert_eq!(block.rows[&[2; 32]].state, SendState::PresumedDead);
    assert_eq!(block.rows[&[2; 32]].lock_baseline, None);
    assert_eq!(block.rows[&[3; 32]].state, SendState::Abandoned);
    assert_eq!(block.rows[&[3; 32]].lock_baseline, Some(dispatch_height));
    assert_eq!(block.rows[&[4; 32]].state, SendState::Abandoned);
    assert_eq!(block.rows[&[4; 32]].lock_baseline, None);
    assert_eq!(block.rows[&[5; 32]].state, SendState::Dispatched);
    assert_eq!(block.rows[&[5; 32]].lock_baseline, Some(43));
    assert!(!block.rows.contains_key(&[9; 32]));
}
