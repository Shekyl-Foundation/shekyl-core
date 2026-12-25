// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner's reply conversion, its end guard, and the local drain's
//! stop. The owner end to end is the loopback harness's
//! (`shekyl-p2p-harness`, `tests/chain_sync_loopback.rs`).

use shekyl_chain_ingest::service::{ArrivalTag, CannotFollow, Refusal, Reply};
use shekyl_chain_ingest::PopBeyondReorgCap;
use shekyl_chain_rules::{CenRow, InvalidBlock, Locus};
use shekyl_types::{BlockCount, BlockHash, BlockHeight};

use crate::outcome::{of_refusal, of_reply};
use shekyl_chain_sync::{Outcome, SyncState};

/// A refused offer reaches the model as the outcome its refusal names. A
/// dry bucket is `Throttled`, never `NoRoom`: the model takes the seat back
/// and asks for the body (2026-11-02, a node `behind` with every offer
/// throttled, each frozen as `NoRoom`). A bound span takes no token since
/// the same day (`shekyl_chain_ingest::service::BoundArrival`), and the
/// owner forgets its sampled room after any `NoRoom`, so a seat report
/// follows every refusal that waits for one ([`super::Owner::offer`]).
#[test]
fn every_door_refusal_has_an_outcome() {
    let cases = [
        (Refusal::NoRoom, true, 10, Some(100), Outcome::NoRoom),
        (Refusal::Throttled, true, 10, Some(100), Outcome::Throttled),
        (Refusal::Throttled, false, 10, None, Outcome::Throttled),
        (
            Refusal::StoreUnreadable,
            true,
            10,
            Some(100),
            Outcome::StoreUnreadable,
        ),
        (
            Refusal::Oversize,
            true,
            101,
            Some(100),
            Outcome::Oversize { invalidate: true },
        ),
        (
            Refusal::Oversize,
            false,
            101,
            Some(100),
            Outcome::Oversize { invalidate: false },
        ),
        (Refusal::Oversize, true, 100, Some(100), Outcome::Again),
        (Refusal::Oversize, true, 101, None, Outcome::Again),
    ];
    for (refusal, solicited, bytes, max, expected) in cases {
        assert_eq!(
            of_refusal(refusal, solicited, bytes, max),
            expected,
            "{refusal:?} solicited={solicited} bytes={bytes} max={max:?}"
        );
    }
}

#[test]
fn every_entry_reply_has_an_outcome() {
    let verdict = InvalidBlock::new(CenRow::B2, Locus::Block);
    let hash = BlockHash::from_bytes([7; 32]);
    let cases = [
        (
            Reply::Connected {
                height: BlockHeight::ZERO,
                hash,
            },
            Outcome::Connected {
                height: BlockHeight::ZERO,
            },
        ),
        (Reply::Refused(verdict), Outcome::Refused { verdict }),
        (Reply::Unlinked { at: hash }, Outcome::Unlinked { at: hash }),
        (Reply::AlreadyHeld, Outcome::Noted),
        (
            Reply::Held {
                height: BlockHeight::ZERO,
            },
            Outcome::Noted,
        ),
        (
            Reply::PromotionRefused {
                at: BlockHeight::ZERO,
                hash,
                refused: verdict,
            },
            Outcome::PromotionRefused {
                verdict,
                block: hash,
            },
        ),
        (
            Reply::MissingBodies {
                hash,
                indices: vec![1, 3],
            },
            Outcome::MissingBodies {
                indices: vec![1, 3],
            },
        ),
        (Reply::Cancelled { by: ArrivalTag(4) }, Outcome::Again),
        (Reply::Stopped, Outcome::Again),
        (
            Reply::BeyondCap(PopBeyondReorgCap {
                depth: BlockCount::ONE,
                cap: BlockCount::ONE,
            }),
            Outcome::BeyondCap,
        ),
        (
            Reply::Switched {
                demoted: Vec::new(),
                promoted: Vec::new(),
            },
            Outcome::Noted,
        ),
        (
            Reply::Switched {
                demoted: vec![(BlockHeight::from_raw(7), BlockHash::from_bytes([8; 32]))],
                promoted: vec![
                    (BlockHeight::from_raw(7), BlockHash::from_bytes([9; 32])),
                    (BlockHeight::from_raw(8), hash),
                ],
            },
            Outcome::Connected {
                height: BlockHeight::from_raw(8),
            },
        ),
        (
            Reply::CannotFollow(CannotFollow::BelowFloor {
                tip: BlockHeight::ZERO,
                floor: BlockHeight::ZERO,
            }),
            Outcome::Noted,
        ),
    ];
    for (reply, expected) in cases {
        assert_eq!(
            of_reply(reply.clone(), true, Some(hash)),
            expected,
            "{reply:?}"
        );
    }
}

/// A connect carries the height the block took, whether the body was
/// requested or announced: the relay is the model's to decide.
#[test]
fn a_connect_carries_its_height_however_the_body_arrived() {
    let height = BlockHeight::from_raw(12);
    let connected = Reply::Connected {
        height,
        hash: BlockHash::from_bytes([3; 32]),
    };
    assert_eq!(
        of_reply(
            connected.clone(),
            false,
            Some(BlockHash::from_bytes([3; 32]))
        ),
        Outcome::Connected { height }
    );
    assert_eq!(
        of_reply(connected, true, None),
        Outcome::Connected { height }
    );
}

/// A switch is a connect only when this arrival is the new tip. The model
/// then relays it by the connect's rule. Any other tip, an empty promotion,
/// or an offer the owner no longer holds, is noted.
#[test]
fn a_switch_is_a_connect_only_when_the_arrival_is_the_new_tip() {
    let arrival = BlockHash::from_bytes([7; 32]);
    let height = BlockHeight::from_raw(8);
    let switched = |tip: BlockHash| Reply::Switched {
        demoted: vec![(BlockHeight::from_raw(7), BlockHash::from_bytes([8; 32]))],
        promoted: vec![
            (BlockHeight::from_raw(7), BlockHash::from_bytes([9; 32])),
            (height, tip),
        ],
    };
    assert_eq!(
        of_reply(switched(arrival), true, Some(arrival)),
        Outcome::Connected { height }
    );
    assert_eq!(
        of_reply(switched(arrival), false, Some(arrival)),
        Outcome::Connected { height }
    );
    assert_eq!(
        of_reply(
            switched(BlockHash::from_bytes([9; 32])),
            true,
            Some(arrival)
        ),
        Outcome::Noted
    );
    assert_eq!(of_reply(switched(arrival), true, None), Outcome::Noted);
    assert_eq!(
        of_reply(
            Reply::Switched {
                demoted: Vec::new(),
                promoted: Vec::new(),
            },
            true,
            Some(arrival),
        ),
        Outcome::Noted
    );
}

/// Every exit publishes `NoView` and drops the sender, so the watch
/// closes on that state. Facts and the follower read a closed watch as
/// `NoView`; a reader that only borrows sees the publish. The same guard
/// reports how the task ended: the cause an exit set, a panic when none
/// did, and a stop when one was asked.
#[test]
fn an_owner_exit_publishes_no_view_and_reports_how_it_ended() {
    let (sender, mut seen) = tokio::sync::watch::channel(SyncState::Synced);
    let (ended_tx, ended) = tokio::sync::watch::channel(None);
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let mut live = super::EndGuard {
        state: sender,
        ended: ended_tx.clone(),
        stop: stop.clone(),
        how: super::Ended::Failed(super::EndCause::Panicked),
    };
    assert_eq!(*seen.borrow(), SyncState::Synced);
    assert_eq!(*ended.borrow(), None, "a running owner has not ended");
    live.how = super::Ended::Failed(super::EndCause::PortClosed);
    drop(live);
    assert_eq!(*seen.borrow_and_update(), SyncState::NoView);
    assert!(
        seen.has_changed().is_err(),
        "the watch stayed open after the owner"
    );
    assert_eq!(
        *ended.borrow(),
        Some(super::Ended::Failed(super::EndCause::PortClosed))
    );
    // An unwind runs the guard with no exit's cause set: a panic.
    let (sender, _seen) = tokio::sync::watch::channel(SyncState::Synced);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = super::EndGuard {
            state: sender,
            ended: ended_tx.clone(),
            stop: stop.clone(),
            how: super::Ended::Failed(super::EndCause::Panicked),
        };
        panic!("the owner's task");
    }));
    assert!(unwound.is_err());
    assert_eq!(
        *ended.borrow(),
        Some(super::Ended::Failed(super::EndCause::Panicked))
    );
    // A task cancelled after a stop was asked (the owner's runtime shut
    // down under it) ended by the stop, not by a failure.
    stop_tx.send_replace(true);
    let (sender, mut stopped) = tokio::sync::watch::channel(SyncState::Synced);
    drop(super::EndGuard {
        state: sender,
        ended: ended_tx,
        stop,
        how: super::Ended::Failed(super::EndCause::Panicked),
    });
    assert_eq!(*ended.borrow(), Some(super::Ended::Stopped));
    assert_eq!(*stopped.borrow_and_update(), SyncState::NoView);
    assert!(stopped.has_changed().is_err());
}

/// **An owner task dropped before its first poll still reports its end.**
/// [`super::Running::stop`] can shut the owner's runtime down before the
/// worker polls the task, and the runtime then drops it unpolled: the
/// loopback harness stops a node that way on every run. The guard is built
/// when the task is made ([`super::reported`]), so that drop is a stop
/// when one was asked and a cancel otherwise, and a task that runs out
/// reports the end its body returned.
///
/// Red edits: build the guard inside `reported`'s `async` block (the
/// unpolled drop sends nothing; `ended` reads `None`); or let the block
/// capture `end.how` alone (the guard reports as `reported` returns,
/// before the task has run).
#[test]
fn an_owner_task_dropped_before_its_first_poll_reports_its_end() {
    use super::{EndCause, Ended};
    // A stop asked, then the runtime drops the task unpolled.
    let (state_tx, mut seen) = tokio::sync::watch::channel(SyncState::Synced);
    let (ended_tx, ended) = tokio::sync::watch::channel(None);
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let task = super::reported(state_tx, ended_tx, stop, std::future::pending());
    assert_eq!(*ended.borrow(), None, "a task not yet run has ended");
    stop_tx.send_replace(true);
    drop(task);
    assert_eq!(*ended.borrow(), Some(Ended::Stopped));
    assert_eq!(*seen.borrow_and_update(), SyncState::NoView);
    assert!(
        seen.has_changed().is_err(),
        "the watch stayed open after the owner"
    );
    // No stop asked: a cancel, read as the guard reads an unwind.
    let (state_tx, _seen) = tokio::sync::watch::channel(SyncState::Synced);
    let (ended_tx, ended) = tokio::sync::watch::channel(None);
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    drop(super::reported(
        state_tx,
        ended_tx,
        stop,
        std::future::pending(),
    ));
    assert_eq!(*ended.borrow(), Some(Ended::Failed(EndCause::Panicked)));
    // A task that runs out reports the end its body returned.
    let (state_tx, _seen) = tokio::sync::watch::channel(SyncState::Synced);
    let (ended_tx, ended) = tokio::sync::watch::channel(None);
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let task = super::reported(state_tx, ended_tx, stop, async {
        Ended::Failed(EndCause::PortClosed)
    });
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(task);
    assert_eq!(*ended.borrow(), Some(Ended::Failed(EndCause::PortClosed)));
}

/// A prove job that could not judge an item ends the owner, and the end
/// names the fault with its seeds: what `Node::ended()` carries as
/// `NodeEnd::Sync` and the daemon's stop line prints. The guard reports
/// that end as every other end.
///
/// The job's half is `executor_tests::an_item_under_another_seed_is_not_judged`.
/// No test drives a whole owner into this end: the model names one seed
/// per job by construction, and the executor's boundary is the production
/// one, so neither fault can be caused from outside the task. The drain
/// that stops on the fault is `an_unjudged_input_leaves_the_rest_unread`.
///
/// Red edit: have `EndCause`'s `Display` write `text()` for every cause:
/// the line loses the two seeds.
#[test]
fn an_unjudged_proof_is_an_end_that_names_its_fault() {
    use crate::executor::ProveFault;
    use shekyl_types::BlockHash;

    let asked = BlockHash::from_bytes([7; 32]);
    let lent = BlockHash::from_bytes([6; 32]);
    let cause = super::EndCause::ProofUnjudged(ProveFault::SeedNotLent { asked, lent });
    assert_eq!(
        cause.text(),
        "a header proof was asked under a seed its job did not borrow"
    );
    let line = cause.to_string();
    assert!(line.starts_with(cause.text()), "{line}");
    assert!(
        line.contains(&format!("{asked:?}")) && line.contains(&format!("{lent:?}")),
        "the end names both seeds: {line}"
    );
    let clock = super::EndCause::ProofUnjudged(ProveFault::ClockBeforeEpoch);
    assert_eq!(clock.to_string(), clock.text());
    assert_ne!(clock, cause, "the two faults are two ends");

    let (sender, _seen) = tokio::sync::watch::channel(SyncState::Synced);
    let (ended_tx, ended) = tokio::sync::watch::channel(None);
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    drop(super::EndGuard {
        state: sender,
        ended: ended_tx,
        stop,
        how: super::Ended::Failed(cause),
    });
    assert_eq!(*ended.borrow(), Some(super::Ended::Failed(cause)));
}

/// An unjudged proof stops `pump_local` on that fault. The input queued
/// behind it stays queued, and the tip and latch watches stay unseen.
/// The closure is `end_of`, which `Owner::input` applies through.
/// Building an `Owner` would stand up the store, the door and the timer
/// for a drain that does not touch them.
///
/// Red edit: in `pump_local`, keep applying after `apply` returns
/// `Break`. The input behind the fault is consumed, or a watch is
/// marked seen.
#[test]
fn an_unjudged_input_leaves_the_rest_unread() {
    use std::ops::ControlFlow;

    use crate::executor::ProveFault;
    use shekyl_chain_store::codec::FollowingDegraded;
    use shekyl_types::BlockHash;

    let asked = BlockHash::from_bytes([7; 32]);
    let lent = BlockHash::from_bytes([6; 32]);
    let fault = ProveFault::SeedNotLent { asked, lent };
    let cause = super::EndCause::ProofUnjudged(fault);

    let (input_tx, mut input_rx) = tokio::sync::mpsc::unbounded_channel();
    input_tx
        .send(super::Input::Unjudged(fault))
        .expect("the input queue is open");
    input_tx
        .send(super::Input::AlarmRefused)
        .expect("the input queue is open");

    let (_tip_tx, mut tips) =
        tokio::sync::watch::channel(shekyl_chain_ingest::TipChanged { seq: 0, tip: None });
    tips.mark_changed();
    let (_latch_tx, mut latch) = tokio::sync::watch::channel::<Option<FollowingDegraded>>(None);
    latch.mark_changed();

    let mut applied = false;
    let flow = super::pump_local(&mut input_rx, &mut tips, &mut latch, |input| {
        let kept = super::end_of(input)?;
        assert!(
            !matches!(kept, super::Input::Unjudged(_)),
            "an unjudged proof was applied"
        );
        applied = true;
        ControlFlow::Continue(())
    });

    match flow {
        ControlFlow::Break(end) => assert_eq!(end, cause),
        ControlFlow::Continue(_) => panic!("the drain applied past the fault"),
    }
    assert!(!applied, "an input behind the fault was applied");
    assert!(
        matches!(input_rx.try_recv(), Ok(super::Input::AlarmRefused)),
        "the input behind the fault was consumed"
    );
    assert!(
        tips.has_changed().expect("the tip watch is open"),
        "the tip watch was marked seen"
    );
    assert!(
        latch.has_changed().expect("the latch watch is open"),
        "the latch watch was marked seen"
    );
}

/// A body or bundle body request this node cannot serve is still answered:
/// a body request with every hash missed, a bundle body request with
/// nothing. The asker holds the request's place on the session until an
/// answer comes.
///
/// Red edit: drop the `or_else` from `answer_bodies` or
/// `answer_bundle_bodies`. The fault then comes back and nothing is sent.
#[test]
fn a_body_request_not_served_is_answered() {
    let request = shekyl_levin::RequestBodies {
        hashes: vec![[1; 32], [2; 32]],
    };
    let missed = super::encode_reply(&shekyl_p2p_session::Reply::Bodies(
        shekyl_levin::ResponseBodies {
            bodies: Vec::new(),
            deferred: Vec::new(),
            missed_ids: request.hashes.clone(),
        },
    ));
    assert_eq!(
        super::answer_bodies(&request, Err("the store did not read".into())),
        missed,
        "every hash missed"
    );
    let nothing = super::encode_reply(&shekyl_p2p_session::Reply::BundleBodies(
        shekyl_levin::ResponseBundleBodies { bodies: Vec::new() },
    ));
    assert_eq!(
        super::answer_bundle_bodies(Err("the store did not read".into())),
        nothing,
        "nothing"
    );
}

/// What the model is told when a body request's cap did not read
/// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). The command arm sends and arms
/// a deadline only for a cap that read; every arm here is a request that
/// is not sent and not armed. A branch's missing claims are the branch's.
/// A recorded read that failed is the store's, on a branch span as on the
/// local chain. A refused claim is the invalid block, with the consensus
/// refusal its claim is (§18.4).
///
/// Red edits: class a refused claim as the branch's unread cap (the block
/// is then a stall, never invalid); class a recorded read on the branch as
/// the branch's stall (a store fault then stalls the branch).
#[test]
fn a_cap_that_does_not_read_names_who_it_belongs_to() {
    use crate::caps::{BranchClaimsFault, CapDisposition, CapNotRead, CapsFault};
    use shekyl_chain_rules::{CenRow, ClaimRefused, InvalidBlock, Locus};
    use shekyl_chain_store::store::{AltCannot, StoreCannot, StoreError};

    let branch = CapNotRead::Claims(BranchClaimsFault::NoBodies(BlockHash::from_bytes([3; 32])));
    assert_eq!(branch.disposition(), CapDisposition::Branch);
    let unlinked = CapNotRead::Claims(BranchClaimsFault::Store(
        AltCannot::Unlinked {
            at: BlockHash::from_bytes([9; 32]),
        }
        .into(),
    ));
    assert_eq!(unlinked.disposition(), CapDisposition::Branch);
    let block = BlockHash::from_bytes([4; 32]);
    let refused = CapNotRead::Claims(BranchClaimsFault::Refused {
        block,
        why: ClaimRefused::TooManyTransactions {
            listed: shekyl_wire::transaction::weight::MAX_BLOCK_TXS + 1,
        },
    });
    assert!(refused.to_string().contains("claims what no valid block"));
    assert_eq!(
        refused.disposition(),
        CapDisposition::Refused {
            block,
            verdict: InvalidBlock::new(CenRow::F14, Locus::Block),
        }
    );
    let fork = CapsFault::Branch(shekyl_chain_rules::BranchSizesFault::ForkAboveTip {
        fork: BlockHeight::from_raw(5),
        tip: None,
    });
    assert_eq!(
        CapNotRead::BranchSizes(fork).disposition(),
        CapDisposition::Branch
    );
    let corrupt = || {
        shekyl_chain_rules::ViewRead::Corrupt(shekyl_chain_rules::Corrupt::DrawableEpoch {
            epoch: shekyl_types::SettlementEpoch::from_raw(2),
            why: shekyl_chain_rules::DrawableEpochFault::PastBondable(
                shekyl_archival_retention::PastBondable { count: 1, max: 0 },
            ),
        })
    };
    assert_eq!(
        CapNotRead::LocalChain(CapsFault::Read(corrupt())).disposition(),
        CapDisposition::Store
    );
    assert_eq!(
        CapNotRead::BranchSizes(CapsFault::Branch(
            shekyl_chain_rules::BranchSizesFault::Read(corrupt())
        ))
        .disposition(),
        CapDisposition::Store,
        "a recorded read on a branch span is the store's"
    );
    assert_eq!(
        CapNotRead::Claims(BranchClaimsFault::Store(StoreError::Cannot(
            StoreCannot::ReadOnly
        )))
        .disposition(),
        CapDisposition::Store
    );
}

/// The stall line names its cause: the branch whose span's cap does not
/// read, by its fork and the fault, beside the cause it had before, no
/// session covering what is wanted. A fork the runtime does not hold a
/// fault for is named without one.
///
/// Red edit: answer the second cause's text whatever the model's
/// `uncapped` fork.
#[test]
fn a_stall_names_the_branch_whose_cap_does_not_read() {
    use crate::caps::{stall_cause, BranchClaimsFault, CapNotRead};

    let fault = CapNotRead::Claims(BranchClaimsFault::Fork {
        named: BlockHeight::from_raw(17),
        stored: BlockHeight::from_raw(16),
    });
    let cause = stall_cause(Some(BlockHeight::from_raw(17)), Some(&fault), None);
    assert!(
        cause.contains("branch leaving the chain at 17") && cause.contains("Fork"),
        "{cause}"
    );
    assert_eq!(
        stall_cause(Some(BlockHeight::from_raw(17)), None, None),
        "the body cap of the branch leaving the chain at 17 does not read"
    );
    assert_eq!(
        stall_cause(None, None, None),
        "no session's chain serves what the node still needs"
    );
    // A clock that is behind refuses newer blocks whoever serves them, and
    // does not hide a branch the node cannot read.
    let behind = Some(std::time::Duration::from_secs(86_400));
    assert_eq!(
        stall_cause(None, None, behind),
        "this computer's clock appears to be behind, so newer blocks are refused"
    );
    assert_eq!(
        stall_cause(Some(BlockHeight::from_raw(17)), None, behind),
        "the body cap of the branch leaving the chain at 17 does not read"
    );
}

/// A reply is matched to the request that went out under its id, in
/// whatever order replies come (Rick, 2026-12-22: a 2017 is matched to its
/// 2016 by request id). Two 2016s are out on one session, and the second
/// is answered first: it is the second block's ask that the reply is
/// judged against, the first's stays out, and an id answered once holds
/// nothing.
///
/// Red edit: have `Asks::answered` take the oldest request out, whatever
/// id the reply carries. The first assert reads the first block.
#[test]
fn a_reply_is_matched_to_its_request_by_id_in_any_order() {
    use super::{Asks, BundleAsk, Out};

    let ask = |block: u8| {
        Out::Bundles(BundleAsk {
            block: BlockHash::from_bytes([block; 32]),
            references: Vec::new(),
        })
    };
    let block_of = |out: Option<Out>| match out {
        Some(Out::Bundles(ask)) => Some(ask.block),
        Some(_) => panic!("a 2016 was kept"),
        None => None,
    };
    let mut asks = Asks::<u32>::default();
    asks.out.insert(5, ask(1));
    asks.out.insert(9, ask(2));
    assert_eq!(
        block_of(asks.answered(&9)),
        Some(BlockHash::from_bytes([2; 32]))
    );
    assert_eq!(block_of(asks.answered(&9)), None, "an id is answered once");
    assert_eq!(
        block_of(asks.answered(&5)),
        Some(BlockHash::from_bytes([1; 32]))
    );
    assert!(asks.out.is_empty());
}

/// A request a session refuses is held back unless the session is closed
/// (Rick, 2026-12-24: no owner treats a refusal as "the session is gone").
/// A command with no place in the send scheduler, and any other refusal
/// that leaves the session open, is a request not taken; only
/// [`SendRefused::Closed`] is the session's end.
///
/// Red edit: in `Unasked::of`, map every refusal but `Full` to `Gone`. A
/// payload that did not encode then reads as a closed session.
///
/// [`SendRefused::Closed`]: shekyl_p2p_session::SendRefused::Closed
#[test]
fn only_a_closed_session_is_gone_to_sync() {
    use shekyl_p2p_session::{Command, SendRefused};

    use super::Unasked;

    assert_eq!(Unasked::of(&SendRefused::Closed), Unasked::Gone);
    let open = [
        SendRefused::Full {
            command: Command::RequestBundleBodies,
            held: 2,
        },
        SendRefused::Open {
            command: Command::StemTransaction,
        },
        SendRefused::Busy,
        SendRefused::Encoding(shekyl_levin::PayloadError::OverCap { got: 2, max: 1 }),
    ];
    for refused in open {
        assert_eq!(Unasked::of(&refused), Unasked::NoRoom, "{refused}");
    }
}
