// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The real command table: the pairings, K, and the share a session's
//! caps make, driven through the link crate's receiver.

use std::time::Duration;

use shekyl_link::{
    second_cell_deadline, CellHeader, Charge, Close, Declared, Event, Flags, MessageHeader,
    MessageId, Received, Receiver, DEADLINE_ALLOWANCE, MAX_ONE_CELL_PAYLOAD, NON_FINAL_BODY_FLOOR,
};

use super::*;
use crate::ingress::CAP_HANDSHAKE;
use crate::{
    CAP_GET_TXPOOL_COMPLEMENT, CAP_NEW_TRANSACTIONS, CAP_REQUEST_BODIES, CAP_REQUEST_BUNDLE_BODIES,
    CAP_REQUEST_COMPACT_MISSING_TX, CAP_REQUEST_HEADERS, CAP_STEM_TRANSACTION,
};

const NOW: Duration = Duration::from_secs(5);

fn declared(bytes: u64) -> Declared {
    Declared::new(u32::try_from(bytes).expect("under 4 GiB"))
}

/// Start a message of `command`, `bytes` long, with a first cell that is
/// the whole message when it fits one.
fn start(
    receiver: &mut Receiver<()>,
    id: u32,
    command: Command,
    bytes: u64,
) -> Result<Event<()>, Close> {
    let whole = usize::try_from(bytes).expect("fits");
    let (flags, payload) = if whole <= MAX_ONE_CELL_PAYLOAD {
        (Flags::OPEN | Flags::LAST, whole)
    } else {
        (Flags::OPEN, NON_FINAL_BODY_FLOOR)
    };
    send(receiver, id, command, bytes, flags, payload)
}

/// Start a message of `command`, `bytes` long, with a first cell of `flags`
/// carrying `payload` bytes.
fn send(
    receiver: &mut Receiver<()>,
    id: u32,
    command: Command,
    bytes: u64,
    flags: Flags,
    payload: usize,
) -> Result<Event<()>, Close> {
    let message = MessageHeader {
        command: command.link(),
        declared: declared(bytes),
    };
    let mut body = message.encode().to_vec();
    body.resize(body.len() + payload, 0);
    let header = CellHeader::for_body(flags, MessageId::new(id), body.len()).expect("a cell");
    let cell = [&header.encode()[..], &body].concat();
    match receiver.receive(NOW, &cell)? {
        Received::Cell { event, .. } => Ok(event),
        Received::Incomplete => panic!("a whole cell"),
    }
}

/// The commands a peer may start, with their caps, largest first.
fn startable(caps: TipCaps) -> Vec<(Command, u64)> {
    let mut all = vec![
        (Command::Handshake, CAP_HANDSHAKE),
        (Command::TimedSync, CAP_HANDSHAKE),
        (Command::NewTransactions, CAP_NEW_TRANSACTIONS),
        (Command::StemTransaction, CAP_STEM_TRANSACTION),
        (Command::NewCompactBlock, caps.compact_block),
        (Command::NewBundle, caps.new_bundle),
        (Command::GetTxpoolComplement, CAP_GET_TXPOOL_COMPLEMENT),
        (
            Command::RequestCompactMissingTx,
            CAP_REQUEST_COMPACT_MISSING_TX,
        ),
        (Command::RequestHeaders, CAP_REQUEST_HEADERS),
        (Command::RequestBodies, CAP_REQUEST_BODIES),
        (Command::RequestBundleBodies, CAP_REQUEST_BUNDLE_BODIES),
    ];
    all.sort_by_key(|(_, cap)| std::cmp::Reverse(*cap));
    all
}

/// The pairings of the layout's command table.
///
/// Red edit: answer 2009 with 2018.
#[test]
fn each_request_has_its_answer() {
    let answers = [
        (1001, Some(1001)),
        (1002, Some(1002)),
        (2002, None),
        (2008, None),
        (2009, Some(2008)),
        (2010, Some(2018)),
        (2011, Some(2012)),
        (2012, None),
        (2013, Some(2014)),
        (2014, None),
        (2015, None),
        (2016, Some(2017)),
        (2017, None),
        (2018, None),
        (2019, None),
    ];
    assert_eq!(answers.len(), Command::ALL.len());
    for (command, answer) in answers {
        assert_eq!(
            LINK_COMMANDS.answer_to(shekyl_link::Command::new(command)),
            answer.map(shekyl_link::Command::new),
            "{command}"
        );
    }
}

/// Every command a peer may start after the handshake is open at its cap
/// at once, each one-cell command cut smaller, and the last whole and held.
/// That is K messages and the share to the byte, and the session admitted
/// every one: nothing is judged against the share.
///
/// Red edit: leave 2010 out of the share, or count the handshake in it.
#[test]
fn a_session_holds_every_command_at_its_cap() {
    // A tip whose bundles take several cells, as a chain with stake has.
    let caps = TipCaps {
        new_bundle: 2_000_000,
        ..TipCaps::of_empty_sections()
    };
    let mut receiver = Receiver::new(caps.on_link(), NOW);
    receiver.establish();
    let after: Vec<(Command, u64)> = startable(caps)
        .into_iter()
        .filter(|(command, _)| *command != Command::Handshake)
        .collect();
    assert_eq!(after.len(), MAX_UNFINISHED_MESSAGES);
    let (last, rest) = after.split_last().expect("K is not zero");
    let mut id = 0;
    for &(command, cap) in rest {
        id += 1;
        let event = send(
            &mut receiver,
            id,
            command,
            cap,
            Flags::OPEN,
            NON_FINAL_BODY_FLOOR,
        )
        .expect("at its cap");
        assert!(matches!(event, Event::Admitted), "{command:?} stays open");
    }
    let Ok(Event::Delivered(_, held)) = start(&mut receiver, id + 1, last.0, last.1) else {
        panic!("the smallest message fits one cell");
    };
    let total: u64 = after.iter().map(|(_, cap)| cap).sum();
    assert_eq!(caps.on_link().share().bytes(), total);
    assert_eq!(receiver.charged().started, total);
    assert_eq!(caps.on_link().before_handshake().bytes(), CAP_HANDSHAKE);
    drop::<Charge>(held);
}

/// Two nodes at two advertised tips have shares that differ by exactly what
/// the tip's caps differ by, and two at one tip have the same share.
///
/// Red edit: read 2015's cap where 2008's is in `TipCaps::on_link`, or the
/// other way about.
#[test]
fn the_share_moves_with_the_advertised_tip_and_nothing_else() {
    let low = TipCaps::of_empty_sections();
    let high = TipCaps {
        compact_block: low.compact_block + 1_000,
        new_bundle: low.new_bundle + 70_000,
    };
    let share = |caps: TipCaps| caps.on_link().share().bytes();
    // The figure `LINK_LAYER_LAYOUT.md` §6 item 3 gives.
    assert_eq!(share(low), 6_234_216);
    assert_eq!(share(high) - share(low), 71_000);
    assert_eq!(low.on_link(), TipCaps::of_empty_sections().on_link());
    // A tip that falls leaves what was advertised in force.
    assert_eq!(share(low.covering(high)), share(high));
}

/// N on a Shekyl link is the 10 commands a peer may start and the 11 replies
/// this node may await, and a message's second cell is due 21 of the largest
/// cells after its first at `LINK_FLOOR_RATE`, and the allowance: 1,376,235
/// bytes at 8 KiB/s is 167.9974365234375 s, rounded up to the nanosecond.
///
/// Red edit: leave the request table out of N.
#[test]
fn a_link_carries_twenty_one_messages_and_their_second_cells_are_due_by_it() {
    let caps = TipCaps::of_empty_sections().on_link();
    assert_eq!(caps.k(), 10);
    assert_eq!(caps.r(), 11);
    let turns = caps.turns();
    assert_eq!(turns, 21);
    assert_eq!(
        second_cell_deadline(turns),
        Duration::new(167, 997_436_524) + DEADLINE_ALLOWANCE
    );
}

/// The caps the receiver admits under are the ones the Levin ingress reads
/// each command under today: at its cap a command is started, and one byte
/// over it is not.
///
/// Red edit: add one to a fixed cap in `start_cap`.
#[test]
fn each_command_is_admitted_to_its_cap() {
    let caps = TipCaps::of_empty_sections();
    for (command, cap) in startable(caps) {
        let fresh = || {
            let mut receiver = Receiver::new(caps.on_link(), NOW);
            if command != Command::Handshake {
                receiver.establish();
            }
            receiver
        };
        start(&mut fresh(), 1, command, cap).expect("at its cap");
        let over = start(&mut fresh(), 1, command, cap + 1).expect_err("over its cap");
        assert_eq!(over.transition(), 5, "{command:?}");
    }
}

/// Before the handshake completes the real table admits 1001, to its cap,
/// and nothing else.
///
/// Red edit: name 1002 the table's handshake.
#[test]
fn the_handshake_comes_first() {
    let caps = TipCaps::of_empty_sections();
    for (command, cap) in startable(caps) {
        let mut receiver = Receiver::new(caps.on_link(), NOW);
        let event = start(&mut receiver, 1, command, cap);
        if command == Command::Handshake {
            assert!(matches!(event, Ok(Event::Delivered(..))), "{event:?}");
        } else {
            assert_eq!(event.expect_err("too early").transition(), 4, "{command:?}");
        }
    }
    let mut receiver = Receiver::new(caps.on_link(), NOW);
    let over = start(&mut receiver, 1, Command::Handshake, CAP_HANDSHAKE + 1);
    assert_eq!(over.expect_err("over its cap").transition(), 5);
    // Once it is done, the handshake is not started again.
    let mut receiver = Receiver::new(caps.on_link(), NOW);
    receiver.establish();
    let again = start(&mut receiver, 1, Command::Handshake, 1).expect_err("again");
    assert_eq!(
        again,
        Close::HandshakeAgain {
            command: Command::Handshake.link()
        }
    );
}
