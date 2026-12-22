// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The real command table: the pairings, K, and the share a session's
//! caps make, driven through the link crate's receiver.

use std::time::Duration;

use shekyl_link::{
    CellHeader, Charge, Close, Declared, Event, Flags, MessageHeader, MessageId, Received,
    Receiver, MAX_ONE_CELL_PAYLOAD, NON_FINAL_BODY_FLOOR,
};

use super::*;
use crate::{
    CAP_BEFORE_SESSION, CAP_GET_TXPOOL_COMPLEMENT, CAP_NEW_TRANSACTIONS, CAP_REQUEST_BODIES,
    CAP_REQUEST_BUNDLE_BODIES, CAP_REQUEST_COMPACT_MISSING_TX, CAP_REQUEST_HEADERS,
};

const NOW: Duration = Duration::from_secs(5);

fn declared(bytes: u64) -> Declared {
    Declared::new(u32::try_from(bytes).expect("under 4 GiB"))
}

/// Start a message of `command`, `bytes` long, with a first cell that is
/// the whole message when it fits one.
fn start(receiver: &mut Receiver, id: u32, command: Command, bytes: u64) -> Result<Event, Close> {
    let whole = usize::try_from(bytes).expect("fits");
    let (flags, payload) = if whole <= MAX_ONE_CELL_PAYLOAD {
        (Flags::OPEN | Flags::LAST, whole)
    } else {
        (Flags::OPEN, NON_FINAL_BODY_FLOOR)
    };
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
        (Command::Handshake, CAP_BEFORE_SESSION),
        (Command::TimedSync, CAP_BEFORE_SESSION),
        (Command::NewTransactions, CAP_NEW_TRANSACTIONS),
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

/// Whether a command is one of the four that may take two cells.
fn multi_cell(command: Command) -> bool {
    matches!(
        command,
        Command::NewTransactions
            | Command::NewCompactBlock
            | Command::GetTxpoolComplement
            | Command::NewBundle
    )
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

/// Every multi-cell command a peer may start is open at its cap at once,
/// beside the largest one-cell message, held. That is the share to the
/// byte, and one byte more closes the session.
///
/// Red edit: leave 2010 out of the share, or drop the one-cell term.
#[test]
fn a_session_holds_every_command_at_its_cap_and_no_more() {
    // A tip whose bundles take several cells, as a chain with stake has.
    let caps = TipCaps {
        new_bundle: 2_000_000,
        ..TipCaps::of_empty_sections()
    };
    let mut receiver = Receiver::new(caps.on_link(), NOW);
    receiver.establish();
    let mut held: Vec<Charge> = Vec::new();
    let mut id = 0;
    let mut total = 0;
    for (command, cap) in startable(caps) {
        if !multi_cell(command) {
            continue;
        }
        id += 1;
        total += cap;
        let event = start(&mut receiver, id, command, cap).expect("within the share");
        assert!(matches!(event, Event::Admitted), "{command:?} takes cells");
    }
    assert_eq!(id, 4);
    let (largest, cap) = startable(caps)
        .into_iter()
        .find(|(command, _)| !multi_cell(*command))
        .expect("there are one-cell commands");
    let Ok(Event::Delivered(_, charge)) = start(&mut receiver, 9, largest, cap) else {
        panic!("the largest one-cell message fits");
    };
    held.push(charge);
    total += cap;
    assert_eq!(caps.on_link().share().bytes(), total);
    assert_eq!(receiver.charged().started, total);
    let over = start(&mut receiver, 10, Command::RequestHeaders, 1).expect_err("one byte over");
    assert_eq!(over.transition(), 7);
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
    assert_eq!(share(high) - share(low), 71_000);
    assert_eq!(low.on_link(), TipCaps::of_empty_sections().on_link());
    // A tip that falls leaves what was advertised in force.
    assert_eq!(share(low.covering(high)), share(high));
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
            receiver.establish();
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
    let over = start(&mut receiver, 1, Command::Handshake, CAP_BEFORE_SESSION + 1);
    assert_eq!(over.expect_err("over its cap").transition(), 5);
}
