// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The receive side against `LINK_LAYER_LAYOUT.md` §5: one test for each
//! transition, the order of the checks, K, the share, the charges and the
//! clocks. Each names the edit that turns it red.

use super::*;
use crate::cell::{
    CellHeader, MAX_CELL_BODY, MAX_CELL_LEN, MAX_ONE_CELL_PAYLOAD, NON_FINAL_BODY_FLOOR,
};
use crate::clock::{DEADLINE_ALLOWANCE, LINK_FLOOR_RATE};
use crate::message::MESSAGE_HEADER_LEN;
use crate::sender::Class;
use crate::table::{CapRule, CommandRow, CommandTable, Kind};

const HELLO: Command = Command::new(1);
const BULK: Command = Command::new(2);
const TIP: Command = Command::new(3);
const ASK: Command = Command::new(4);
const ANSWER: Command = Command::new(5);
/// A request answered by [`TIP`], which is a notice too (2009 and 2008).
const FETCH: Command = Command::new(6);
const UNKNOWN: Command = Command::new(7);

const HELLO_CAP: u32 = 900;
const BULK_CAP: u32 = 200_000;
const TIP_CAP: u32 = 300_000;
const ASK_CAP: u32 = 2_000;
/// Every command a peer may start after the handshake, at its cap.
const SHARE: u64 = 502_100;

const fn cap(bytes: u32) -> Cap {
    Cap::new(Declared::new(bytes))
}

const fn request(
    command: Command,
    bytes: u32,
    answer: Command,
    in_flight: usize,
) -> CommandRow<()> {
    CommandRow {
        command,
        kind: Kind::Request {
            cap: CapRule::Fixed(cap(bytes)),
            answer,
            in_flight,
        },
    }
}

/// How many [`ASK`]s may await replies on one session.
const ASKS: usize = 3;
/// How many [`FETCH`]es may.
const FETCHES: usize = 2;

const TABLE: CommandTable<()> = CommandTable::new(
    &[
        request(HELLO, HELLO_CAP, HELLO, 1),
        CommandRow {
            command: BULK,
            kind: Kind::Notice(CapRule::Fixed(cap(BULK_CAP))),
        },
        CommandRow {
            command: TIP,
            kind: Kind::Notice(CapRule::FollowsTip(())),
        },
        request(ASK, ASK_CAP, ANSWER, ASKS),
        request(FETCH, 100, TIP, FETCHES),
        CommandRow {
            command: ANSWER,
            kind: Kind::Reply,
        },
    ],
    HELLO,
);

fn caps() -> CapsInForce {
    TABLE.in_force(|()| cap(TIP_CAP))
}

/// N on this table's sessions.
fn turns() -> usize {
    caps().turns()
}

/// A message of `declared` bytes' total deadline here.
fn whole_by(declared: u32) -> Duration {
    total_deadline(Declared::new(declared), turns())
}

/// The second-cell deadline here.
fn second_by() -> Duration {
    second_cell_deadline(turns())
}

/// F as a payload length.
const FLOOR: usize = NON_FINAL_BODY_FLOOR;
const OPEN: Flags = Flags::OPEN;
const LAST: Flags = Flags::LAST;
const REPLY: Flags = Flags::REPLY;
const NONE: Flags = Flags::NONE;
const START: Duration = Duration::from_secs(1_000);

fn cell_bytes(flags: Flags, id: u32, body: &[u8]) -> Vec<u8> {
    let header = CellHeader::for_body(flags, MessageId::new(id), body.len()).expect("a cell");
    let mut out = header.encode().to_vec();
    out.extend_from_slice(body);
    out
}

/// A session at [`START`], driven by whole cells.
struct Peer {
    receiver: Receiver<u32>,
    now: Duration,
}

impl Peer {
    fn before_handshake() -> Self {
        assert_eq!(caps().share().bytes(), SHARE);
        assert_eq!(caps().before_handshake().bytes(), u64::from(HELLO_CAP));
        Self {
            receiver: Receiver::new(caps(), START),
            now: START,
        }
    }

    fn established() -> Self {
        let mut peer = Self::before_handshake();
        peer.receiver.establish();
        peer
    }

    fn raw(&mut self, bytes: &[u8]) -> Result<Event<u32>, Close> {
        match self.receiver.receive(self.now, bytes)? {
            Received::Cell { event, rest } => {
                assert!(rest.is_empty(), "one cell at a time");
                Ok(event)
            }
            Received::Incomplete => panic!("a whole cell"),
        }
    }

    /// A message's first cell.
    fn open(
        &mut self,
        flags: Flags,
        id: u32,
        command: Command,
        declared: u32,
        payload: usize,
    ) -> Result<Event<u32>, Close> {
        let header = MessageHeader {
            command,
            declared: Declared::new(declared),
        };
        let mut body = header.encode().to_vec();
        body.resize(MESSAGE_HEADER_LEN + payload, 0xA5);
        self.raw(&cell_bytes(OPEN | flags, id, &body))
    }

    /// A later cell.
    fn more(&mut self, flags: Flags, id: u32, payload: usize) -> Result<Event<u32>, Close> {
        self.raw(&cell_bytes(flags, id, &vec![0x5A; payload]))
    }

    /// This node sent `request` under `id`, entitling `entitled` bytes,
    /// and its last cell is cut: its reply may open.
    fn asked(&mut self, id: u32, request: Command, entitled: u32) {
        self.leaving(id, request, entitled);
        self.left(id);
    }

    /// This node handed `request` to its sender under `id`, for the key
    /// `id`: its last cell is not cut yet.
    fn leaving(&mut self, id: u32, request: Command, entitled: u32) {
        let entitlement = Entitlement {
            request: TABLE.request(request).expect("a request"),
            entitled: cap(entitled),
        };
        let fresh = Fresh::named(MessageId::new(id));
        assert_eq!(
            self.receiver.register(fresh, entitlement, id),
            MessageId::new(id)
        );
    }

    /// Request `id`'s last cell is cut now.
    fn left(&mut self, id: u32) {
        self.receiver
            .left(MessageId::new(id), Place::of(Class::new(0)), self.now);
    }

    fn started(&self) -> u64 {
        self.receiver.charged().started
    }

    fn requested(&self) -> u64 {
        self.receiver.charged().requested
    }

    fn wait(&mut self, time: Duration) {
        self.now += time;
    }
}

fn admitted(event: &Result<Event<u32>, Close>) {
    assert!(matches!(event, Ok(Event::Admitted)), "{event:?}");
}

fn appended(event: &Result<Event<u32>, Close>) {
    assert!(matches!(event, Ok(Event::Appended)), "{event:?}");
}

fn delivered(event: Result<Event<u32>, Close>) -> (Message, Charge) {
    match event {
        Ok(Event::Delivered(message, charge)) => (message, charge),
        Ok(Event::Answered {
            message,
            charge,
            key,
            place,
        }) => {
            assert_eq!(key, message.id.get(), "the reply brings its key back");
            assert_eq!(place, Place::of(Class::new(0)), "and its place");
            (message, charge)
        }
        other => panic!("a whole message: {other:?}"),
    }
}

/// The session closed under `transition`, and holds nothing.
fn closed(peer: &mut Peer, event: Result<Event<u32>, Close>, transition: u8) -> Close {
    let cause = event.expect_err("the session closes");
    assert_eq!(cause.transition(), transition, "{cause}");
    assert_eq!(peer.started(), 0, "{cause}");
    assert_eq!(peer.requested(), 0, "{cause}");
    assert_eq!(
        peer.more(LAST, 1, 0).expect_err("closed for good"),
        cause,
        "a closed session answers its first cause"
    );
    cause
}

/// Transition 1. A cell the codec refuses, and one under the floor without `LAST`, a
/// dummy included. At the floor the cell is taken.
///
/// Red edit: drop the `under_floor` check from `Session::cell`.
#[test]
fn transition_1_a_malformed_or_short_cell_closes() {
    let mut peer = Peer::established();
    let event = peer.raw(&[3, 0, 0]);
    let cause = closed(&mut peer, event, 1);
    assert_eq!(
        cause,
        Close::Cell(CellRefusal::LengthUnderHeader { length: 3 })
    );

    let header = MESSAGE_HEADER_LEN;
    let mut peer = Peer::established();
    let event = peer.open(NONE, 1, BULK, 5_000, FLOOR - header - 1);
    let cause = closed(&mut peer, event, 1);
    assert_eq!(cause, Close::UnderFloor { body: FLOOR - 1 });

    let mut peer = Peer::established();
    let event = peer.more(Flags::DUMMY, 0, FLOOR - 1);
    closed(&mut peer, event, 1);

    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 5_000, FLOOR - header));
    appended(&peer.more(NONE, 1, FLOOR));
}

/// Transition 2. A dummy changes nothing: no charge, no deadline, and it does not
/// stand for a message's second cell.
///
/// Red edit: clear every open message's second-cell deadline on a dummy.
#[test]
fn transition_2_a_dummy_is_dropped() {
    let mut peer = Peer::established();
    // Long enough that its second cell is due before its last.
    peer.receiver.set_caps(TABLE.in_force(|()| cap(4_000_000)));
    admitted(&peer.open(NONE, 1, TIP, 4_000_000, FLOOR));
    let before = (peer.receiver.charged(), peer.receiver.next_deadline());
    assert_eq!(
        before.1,
        Some(START + second_by() + Duration::from_nanos(1))
    );
    assert!(matches!(
        peer.more(Flags::DUMMY, 0, FLOOR),
        Ok(Event::Dropped)
    ));
    assert_eq!(
        (peer.receiver.charged(), peer.receiver.next_deadline()),
        before
    );
}

/// Transition 3. An id the peer has open is not opened again. Its own ids and this
/// node's request ids are apart, so the same number may be open on both.
///
/// Red edit: drop the `AlreadyOpen` check. The cell then closes under 6.
#[test]
fn transition_3_an_open_id_is_not_opened_again() {
    let mut peer = Peer::established();
    peer.asked(1, ASK, 5_000);
    admitted(&peer.open(NONE, 1, BULK, 5_000, FLOOR));
    admitted(&peer.open(REPLY, 1, ANSWER, 5_000, FLOOR));
    let event = peer.open(NONE, 1, BULK, 5_000, FLOOR);
    let cause = closed(&mut peer, event, 3);
    assert_eq!(
        cause,
        Close::AlreadyOpen {
            id: MessageId::new(1)
        }
    );
}

/// Transition 4. An unknown command, and one that only answers.
///
/// Red edit: treat `Start::ReplyOnly` as startable under any cap.
#[test]
fn transition_4_an_unknown_or_reply_command_is_not_started() {
    let mut peer = Peer::established();
    let event = peer.open(LAST, 1, UNKNOWN, 0, 0);
    let cause = closed(&mut peer, event, 4);
    assert_eq!(cause, Close::UnknownCommand { command: UNKNOWN });

    let mut peer = Peer::established();
    let event = peer.open(LAST, 1, ANSWER, 0, 0);
    let cause = closed(&mut peer, event, 4);
    assert_eq!(cause, Close::StartedReply { command: ANSWER });
}

/// Before the handshake completes, only its command is admitted, at its own
/// cap, whether the peer starts it or answers with it, and the share is the
/// handshake's cap.
///
/// Red edit: start the session established, or have `Receiver::share` give
/// the established share before the handshake.
#[test]
fn before_the_handshake_only_its_command_is_admitted() {
    let mut peer = Peer::before_handshake();
    assert_eq!(peer.receiver.share(), Some(caps().before_handshake()));
    let event = peer.open(LAST, 1, ASK, 10, 10);
    let cause = closed(&mut peer, event, 4);
    assert_eq!(cause, Close::BeforeHandshake { command: ASK });

    let mut peer = Peer::before_handshake();
    let event = peer.open(LAST, 1, HELLO, HELLO_CAP + 1, 901);
    closed(&mut peer, event, 5);

    let mut peer = Peer::before_handshake();
    peer.asked(9, ASK, 100);
    let event = peer.open(REPLY | LAST, 9, ANSWER, 1, 1);
    closed(&mut peer, event, 4);

    let mut peer = Peer::before_handshake();
    peer.asked(9, HELLO, HELLO_CAP);
    drop(delivered(peer.open(REPLY | LAST, 9, HELLO, 900, 900)));
    drop(delivered(peer.open(LAST, 1, HELLO, 900, 900)));
    peer.receiver.establish();
    assert_eq!(peer.receiver.share(), Some(caps().share()));
    drop(delivered(peer.open(LAST, 2, ASK, 10, 10)));
}

/// Transition 5. One byte over a command's cap, the tip's caps included.
///
/// Red edit: compare with `<=` one byte up in `Cap::admits`.
#[test]
fn transition_5_a_message_over_its_cap_closes() {
    for (command, most) in [(BULK, BULK_CAP), (TIP, TIP_CAP), (ASK, ASK_CAP)] {
        let mut peer = Peer::established();
        admitted(&peer.open(NONE, 1, command, most, FLOOR));
        assert_eq!(peer.started(), u64::from(most));

        let mut peer = Peer::established();
        let event = peer.open(NONE, 1, command, most + 1, FLOOR);
        let cause = closed(&mut peer, event, 5);
        assert_eq!(
            cause,
            Close::OverCap {
                command,
                declared: Declared::new(most + 1),
                cap: cap(most)
            }
        );
    }
}

/// 6, K. A second message of a command whose last is unfinished closes, one
/// that fits its cell included. Different commands interleave, and a
/// finished command opens again.
///
/// Red edit: check only cells without `LAST`.
#[test]
fn transition_6_one_unfinished_message_a_command() {
    for flags in [NONE, LAST] {
        let mut peer = Peer::established();
        admitted(&peer.open(NONE, 1, BULK, 5_000, FLOOR));
        let declared = if flags == LAST { 600 } else { 5_000 };
        let event = peer.open(flags, 2, BULK, declared, 600);
        let cause = closed(&mut peer, event, 6);
        assert_eq!(cause, Close::CommandOpen { command: BULK });
    }

    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 1_536, 512));
    admitted(&peer.open(NONE, 2, TIP, 1_536, 512));
    drop(delivered(peer.open(LAST, 3, ASK, 100, 100)));
    drop(delivered(peer.open(LAST, 4, ASK, 100, 100)));
    appended(&peer.more(NONE, 1, 512));
    appended(&peer.more(NONE, 2, 512));
    let (second, _) = delivered(peer.more(LAST, 2, 512));
    assert_eq!((second.command, second.payload.len()), (TIP, 1_536));
    admitted(&peer.open(NONE, 5, TIP, 1_536, 512));
    let (first, _) = delivered(peer.more(LAST, 1, 512));
    assert_eq!((first.command, first.id.get()), (BULK, 1));
}

/// The share is every command a peer may start, each at its cap at once:
/// three open, the fourth whole and held, fill it to the byte. No cell is
/// judged against it (transition 7 is retired): what transitions 5 and 6
/// admit cannot pass it while the session reads nothing as an owner holds
/// a message. Before the handshake it is the handshake's cap, and a closed
/// session has none.
///
/// Red edit: leave a command out of `Share::of`, or count the handshake.
#[test]
fn the_share_is_every_startable_command_at_its_cap() {
    let mut peer = Peer::before_handshake();
    assert_eq!(
        peer.receiver.share().map(Share::bytes),
        Some(u64::from(HELLO_CAP))
    );
    peer.receiver.establish();
    assert_eq!(peer.receiver.share().map(Share::bytes), Some(SHARE));
    admitted(&peer.open(NONE, 1, BULK, BULK_CAP, 60_000));
    admitted(&peer.open(NONE, 2, TIP, TIP_CAP, 60_000));
    // A one-cell command cut smaller stays open like any other.
    admitted(&peer.open(NONE, 3, ASK, ASK_CAP, FLOOR));
    let (_, held) = delivered(peer.open(LAST, 4, FETCH, 100, 100));
    assert_eq!(peer.started(), SHARE);
    peer.more(NONE, 99, FLOOR).expect_err("closes");
    assert_eq!(peer.receiver.share(), None);
    assert_eq!(peer.started(), 100, "what an owner holds stays charged");
    drop(held);
    assert_eq!(peer.started(), 0);
}

/// 4, once the handshake is done: the peer starting it again closes at its
/// opening cell, under its own cause, before its size is judged.
///
/// Red edit: drop the second-handshake check from `Session::admit`.
#[test]
fn a_second_handshake_closes_at_its_opening_cell() {
    for declared in [HELLO_CAP, HELLO_CAP + 1] {
        let mut peer = Peer::established();
        let event = peer.open(NONE, 1, HELLO, declared, FLOOR);
        let cause = closed(&mut peer, event, 4);
        assert_eq!(cause, Close::HandshakeAgain { command: HELLO });
    }
}

/// Transition 8. Admission charges the declared length, whatever has arrived, and
/// fixes both deadlines.
///
/// Red edit: charge the payload that arrived.
#[test]
fn transition_8_admission_charges_the_declared_length() {
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 100_000, FLOOR));
    assert_eq!(peer.started(), 100_000);
    assert_eq!(peer.requested(), 0);
    assert!(whole_by(600) < second_by());
    assert!(whole_by(100_000) > second_by());
    assert_eq!(
        peer.receiver.next_deadline(),
        Some(START + second_by() + Duration::from_nanos(1))
    );
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 600, FLOOR));
    assert_eq!(
        peer.receiver.next_deadline(),
        Some(START + whole_by(600) + Duration::from_nanos(1))
    );
}

/// Transition 9. A reply opens under its request: at the command the request expects,
/// within what it entitles, and once. The request's charge is lowered to
/// what the reply declares.
///
/// Red edit: drop `charge.lower`, or leave the entry in the table.
#[test]
fn transition_9_a_reply_opens_under_its_request() {
    let mut peer = Peer::established();
    peer.asked(7, ASK, 400_000);
    assert_eq!(peer.requested(), 400_000, "charged when it is sent");
    admitted(&peer.open(REPLY, 7, ANSWER, 1_000, FLOOR));
    assert_eq!(peer.requested(), 1_000, "lowered at its first cell");
    assert_eq!(peer.started(), 0, "a reply is not on the share");
    let (message, charge) = delivered(peer.more(REPLY | LAST, 7, 1_000 - FLOOR));
    assert!(message.reply);
    assert_eq!(charge.declared(), Declared::new(1_000));
    drop(charge);
    assert_eq!(peer.requested(), 0);
    let event = peer.open(REPLY | LAST, 7, ANSWER, 1, 1);
    closed(&mut peer, event, 10);

    let mut peer = Peer::established();
    peer.asked(7, ASK, 1_000);
    let event = peer.open(REPLY | LAST, 7, TIP, 1, 1);
    let cause = closed(&mut peer, event, 9);
    assert_eq!(
        cause,
        Close::WrongReply {
            expected: ANSWER,
            got: TIP
        }
    );

    let mut peer = Peer::established();
    peer.asked(7, ASK, 1_000);
    let event = peer.open(REPLY | LAST, 7, ANSWER, 1_001, 1_001);
    let cause = closed(&mut peer, event, 9);
    assert_eq!(
        cause,
        Close::OverEntitled {
            declared: Declared::new(1_001),
            entitled: cap(1_000)
        }
    );
}

/// 9, a command that is a notice and a reply both. As a reply it is judged
/// by its request alone: neither the peer's unfinished notice of the same
/// command nor the notice's cap touches it.
///
/// Red edit: send a reply through `Session::admit`.
#[test]
fn a_notice_that_answers_is_judged_as_the_flag_says() {
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, TIP, TIP_CAP, FLOOR));
    peer.asked(1, FETCH, TIP_CAP + 1);
    admitted(&peer.open(REPLY, 1, TIP, TIP_CAP + 1, FLOOR));
    assert_eq!(peer.started(), u64::from(TIP_CAP));
    assert_eq!(peer.requested(), u64::from(TIP_CAP) + 1);
}

/// Transition 10. A reply to a request this node did not send.
///
/// Red edit: admit an unrequested reply as a peer-started message.
#[test]
fn transition_10_an_unrequested_reply_closes() {
    let mut peer = Peer::established();
    peer.asked(7, ASK, 1_000);
    let event = peer.open(REPLY | LAST, 8, ANSWER, 1, 1);
    let cause = closed(&mut peer, event, 10);
    assert_eq!(
        cause,
        Close::Unrequested {
            id: MessageId::new(8)
        }
    );
}

/// Transition 11. A cell that continues nothing: an id never opened, one that has
/// finished, and one open only in the other id space.
///
/// Red edit: look a continuing cell up in both id spaces.
#[test]
fn transition_11_a_cell_continues_only_what_is_open() {
    let mut peer = Peer::established();
    let event = peer.more(LAST, 1, 1);
    closed(&mut peer, event, 11);

    let mut peer = Peer::established();
    drop(delivered(peer.open(LAST, 1, ASK, 1, 1)));
    let event = peer.more(LAST, 1, 0);
    closed(&mut peer, event, 11);

    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 5_000, FLOOR));
    let event = peer.more(REPLY, 1, FLOOR);
    let cause = closed(&mut peer, event, 11);
    assert_eq!(
        cause,
        Close::NotOpen {
            id: MessageId::new(1)
        }
    );
}

/// Transition 12. A message is exactly its declared length. A cell that is not the
/// last closes at one byte past it, and the last cell closes one byte short
/// of it, in one cell or several. Its bytes come out in order.
///
/// Red edit: drop either length check from `Open::take`.
#[test]
fn transition_12_a_message_is_its_declared_length() {
    let id = MessageId::new(1);
    let declared = Declared::new(1_024);
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 1_024, 512));
    let event = peer.more(LAST, 1, 511);
    let cause = closed(&mut peer, event, 12);
    assert_eq!(
        cause,
        Close::Short {
            id,
            declared,
            received: 1_023
        }
    );
    let mut peer = Peer::established();
    let event = peer.open(LAST, 1, ASK, 10, 9);
    closed(&mut peer, event, 12);

    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 1_024, 512));
    appended(&peer.more(NONE, 1, 512));
    let (message, charge) = delivered(peer.more(LAST, 1, 0));
    assert_eq!(message.payload[..512], [0xA5; 512]);
    assert_eq!(message.payload[512..], [0x5A; 512]);
    assert_eq!(charge.declared(), declared);
}

/// A last cell whose body is `owed` bytes of 0x11 and then `padding` bytes
/// of 0xEE, behind `head`.
fn padded(flags: Flags, id: u32, head: &[u8], owed: usize, padding: usize) -> Vec<u8> {
    let mut body = head.to_vec();
    body.resize(head.len() + owed, 0x11);
    body.resize(head.len() + owed + padding, 0xEE);
    cell_bytes(flags | LAST, id, &body)
}

/// Transition 12, the padding rule (Rick, 2026-12-24). On a message's last cell,
/// the bytes after what the message still owes are padding: the message
/// is delivered at exactly its declared length, and none of the padding is
/// in it. That holds for a cell that continues a message and for a message
/// of one cell, for one byte of padding and for a cell filled to the
/// header's limit.
///
/// Red edit: append the last cell's whole body in `Open::take`.
#[test]
fn transition_12_padding_in_a_last_cell_is_dropped() {
    for padding in [1, 512, MAX_CELL_BODY - 512] {
        let mut peer = Peer::established();
        admitted(&peer.open(NONE, 1, BULK, 1_024, 512));
        let cell = padded(NONE, 1, &[], 512, padding);
        let (message, charge) = delivered(peer.raw(&cell));
        assert_eq!(message.payload.len(), 1_024);
        assert_eq!(message.payload[..512], [0xA5; 512]);
        assert_eq!(message.payload[512..], [0x11; 512]);
        assert_eq!(charge.declared(), Declared::new(1_024));
    }
    for padding in [1, 1_014, MAX_CELL_BODY - MESSAGE_HEADER_LEN - 10] {
        let mut peer = Peer::established();
        let header = MessageHeader {
            command: ASK,
            declared: Declared::new(10),
        };
        let cell = padded(OPEN, 1, &header.encode(), 10, padding);
        let (message, _charge) = delivered(peer.raw(&cell));
        assert_eq!(message.payload, [0x11; 10]);
    }
    // A message that owes nothing more is ended by a cell of padding alone.
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 512, 512));
    let (message, _charge) = delivered(peer.raw(&padded(NONE, 1, &[], 0, 1_018)));
    assert_eq!(message.payload, [0xA5; 512]);
}

/// Transition 12. Padding is not charged: a message whose last cell is filled to the
/// header's limit charges its declared length while its owner holds it and
/// nothing once it is dropped, as an unpadded one does.
///
/// Red edit: charge one byte more than `declared` in `Session::admit`.
#[test]
fn transition_12_padding_is_not_charged() {
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 1_024, 512));
    assert_eq!(peer.started(), 1_024);
    let cell = padded(NONE, 1, &[], 512, MAX_CELL_BODY - 512);
    let (message, charge) = delivered(peer.raw(&cell));
    assert_eq!(peer.started(), 1_024);
    assert_eq!(charge.declared(), Declared::new(1_024));
    assert_eq!(message.payload.len(), 1_024);
    drop(charge);
    assert_eq!(peer.started(), 0);

    let mut peer = Peer::established();
    let header = MessageHeader {
        command: ASK,
        declared: Declared::new(10),
    };
    let cell = padded(OPEN, 1, &header.encode(), 10, 1_000);
    let (_message, charge) = delivered(peer.raw(&cell));
    assert_eq!(peer.started(), 10);
    drop(charge);
    assert_eq!(peer.started(), 0);
}

/// Transition 12. A message's end is always marked: a cell without `LAST` that carries
/// one byte more than the message still owes closes, whether it opens the
/// message or continues it, and so does one that follows a message whose
/// bytes have all arrived.
///
/// Red edit: drop the surplus of a cell that is not the last, as padding.
#[test]
fn transition_12_a_cell_that_is_not_the_last_carries_no_padding() {
    let id = MessageId::new(1);
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 1_024, 512));
    let event = peer.more(NONE, 1, 513);
    let cause = closed(&mut peer, event, 12);
    assert_eq!(
        cause,
        Close::PastDeclared {
            id,
            declared: Declared::new(1_024)
        }
    );

    let mut peer = Peer::established();
    let event = peer.open(NONE, 1, BULK, 512, 513);
    closed(&mut peer, event, 12);

    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 512, 512));
    let event = peer.more(NONE, 1, 512);
    closed(&mut peer, event, 12);
}

/// Transition 12. Padding does not stand in for a message's bytes: a last cell with
/// fewer bytes than the message still owes closes as short, and what it
/// carried is counted as the message's.
///
/// Red edit: deliver a last cell's message at the bytes that arrived.
#[test]
fn transition_12_a_short_last_cell_closes() {
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 2_048, 512));
    let event = peer.more(LAST, 1, 1_535);
    let cause = closed(&mut peer, event, 12);
    assert_eq!(
        cause,
        Close::Short {
            id: MessageId::new(1),
            declared: Declared::new(2_048),
            received: 2_047
        }
    );

    let mut peer = Peer::established();
    let event = peer.open(LAST, 1, ASK, 10, 0);
    closed(&mut peer, event, 12);
}

/// Transition 13. A peer-started message's two deadlines. The second cell's ends once
/// one arrives; neither is moved by bytes. A deadline is met at its last
/// instant and missed one nanosecond later, and the cell that arrives late
/// closes the session.
///
/// Red edit: extend either deadline when a cell arrives, or drop the clock
/// check from `Receiver::receive`, or have `Clock::when` return the
/// deadline's own instant.
#[test]
fn transition_13_a_started_message_is_late_once() {
    let tick = Duration::from_nanos(1);
    let id = MessageId::new(1);
    // Past one cell, the second-cell deadline comes first.
    let big = Declared::new(TIP_CAP);
    let whole = whole_by(TIP_CAP);
    assert!(whole > second_by());

    let open = |by: Duration| {
        let mut peer = Peer::established();
        admitted(&peer.open(NONE, 1, TIP, big.get(), FLOOR));
        assert_eq!(
            peer.receiver.next_deadline(),
            Some(START + second_by() + tick)
        );
        peer.wait(by);
        peer
    };
    let mut peer = open(second_by());
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    appended(&peer.more(NONE, 1, FLOOR));
    assert_eq!(peer.receiver.next_deadline(), Some(START + whole + tick));
    peer.now = START + whole;
    appended(&peer.more(NONE, 1, FLOOR));
    peer.wait(tick);
    let event = peer.more(NONE, 1, FLOOR);
    assert_eq!(closed(&mut peer, event, 13), Close::MessageLate { id });

    let mut peer = open(second_by() + tick);
    let event = peer.more(NONE, 1, FLOOR);
    assert_eq!(closed(&mut peer, event, 13), Close::SecondCellLate { id });

    // With no cell to read, the caller's own wake closes it.
    let mut peer = open(second_by() + tick);
    assert_eq!(
        peer.receiver.expire(peer.now),
        Err(Close::SecondCellLate { id })
    );
}

/// A message's second cell is due when N of the largest cells would have
/// crossed the link at [`LINK_FLOOR_RATE`], one for each message it may
/// carry, and the allowance after that (`WSZ-5`, amended 2026-12-22).
///
/// Red edit: read the second cell's deadline for one message alone.
#[test]
fn the_second_cell_is_due_after_n_largest_cells_at_the_floor_rate() {
    let bytes =
        u128::try_from(MAX_CELL_LEN).expect("fits") * u128::try_from(turns()).expect("fits");
    let nanos = (bytes * 1_000_000_000).div_ceil(u128::from(LINK_FLOOR_RATE));
    let at_floor = Duration::from_nanos(u64::try_from(nanos).expect("fits"));
    assert_eq!(second_by(), at_floor + DEADLINE_ALLOWANCE);
}

/// 13, the floor rate. A message sent at its share of the link,
/// [`LINK_FLOOR_RATE`] over N, from its first cell to its last ends inside
/// its deadline by the allowance. One whose last byte comes after it
/// closes.
///
/// Red edit: leave the allowance out of `total_deadline`, or read it at the
/// link's whole rate.
#[test]
fn a_drip_at_the_floor_rate_is_in_time_and_a_byte_late_is_not() {
    // `LINK_FLOOR_RATE` bytes every N seconds is the rate over N.
    let rate = usize::try_from(LINK_FLOOR_RATE).expect("fits");
    let second = Duration::from_secs(u64::try_from(turns()).expect("fits"));
    let whole = usize::try_from(BULK_CAP).expect("fits");
    let run = |stall: Duration| {
        let mut peer = Peer::established();
        admitted(&peer.open(NONE, 1, BULK, BULK_CAP, rate));
        peer.wait(stall);
        let mut left = whole - rate;
        while left > rate {
            peer.wait(second);
            peer.more(NONE, 1, rate)?;
            left -= rate;
        }
        peer.wait(second);
        peer.more(LAST, 1, left).map(|event| (peer, event))
    };
    let (_, event) = run(DEADLINE_ALLOWANCE).expect("in time");
    drop(delivered(Ok(event)));
    let late = run(DEADLINE_ALLOWANCE + second).map(|_| ());
    assert_eq!(late.map_err(|cause| cause.transition()), Err(13));
}

/// Transition 14. A request's reply is late whether or not it opened, on the request's
/// own deadline: opening it buys no time, and it has no second-cell one.
///
/// Red edit: read the deadline of an awaited reply only, or set an opened
/// reply's from its declared length. Second red edit: have `Clock::when`
/// return the deadline's own instant, at which `expire` still finds it met.
#[test]
fn transition_14_a_reply_is_late_opened_or_not() {
    let tick = Duration::from_nanos(1);
    let by = whole_by(100_000);
    let id = MessageId::new(7);
    for opened in [false, true] {
        let mut peer = Peer::established();
        peer.asked(7, ASK, 100_000);
        if opened {
            admitted(&peer.open(REPLY, 7, ANSWER, 100_000, FLOOR));
        }
        assert_eq!(peer.receiver.next_deadline(), Some(START + by + tick));
        peer.wait(by);
        assert_eq!(peer.receiver.expire(peer.now), Ok(()));
        peer.wait(tick);
        assert_eq!(peer.receiver.expire(peer.now), Err(Close::ReplyLate { id }));
        assert_eq!(peer.requested(), 0);
    }
}

/// The clocks stop while an owner holds the permit, for a message and a
/// request alike, and run on from where they stopped.
///
/// Red edit: have `Clock::at` count a pause.
#[test]
fn a_paused_clock_passes_no_deadline() {
    let hour = Duration::from_secs(3_600);
    let tick = Duration::from_nanos(1);
    let mut peer = Peer::established();
    let first = whole_by(600);
    // The request's deadline is the later: it entitles more bytes.
    peer.asked(7, ASK, 1_000);
    admitted(&peer.open(NONE, 1, BULK, 600, FLOOR));
    peer.wait(Duration::from_secs(20));
    peer.receiver.pause(peer.now);
    assert_eq!(peer.receiver.next_deadline(), None);
    peer.wait(hour);
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    // A second pause and a second resume change nothing.
    peer.receiver.pause(peer.now);
    peer.wait(hour);
    peer.receiver.resume(peer.now);
    peer.wait(Duration::from_secs(1));
    peer.receiver.resume(peer.now);
    let left = first.saturating_sub(Duration::from_secs(21));
    assert_eq!(peer.receiver.next_deadline(), Some(peer.now + left + tick));
    peer.wait(left);
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    peer.wait(tick);
    assert_eq!(
        peer.receiver.expire(peer.now).map_err(|c| c.transition()),
        Err(13)
    );
}

/// A request whose last cell is cut while an owner's lease has paused the
/// clock, and before the session hears the lease's end, is timed from its
/// cut. The lease's end resumes the clock from the instant the owner let
/// go, so the reply deadline is drawn again on the clock as it ran.
///
/// Red edit: in `Receiver::resume`, do not draw again the deadlines of the
/// requests cut while paused; the reply is late the instant the lease's end
/// is heard.
#[test]
fn a_request_cut_before_the_lease_end_is_heard_is_timed_from_its_cut() {
    let tick = Duration::from_nanos(1);
    let by = whole_by(100_000);
    let id = MessageId::new(7);
    let mut peer = Peer::established();
    peer.leaving(7, ASK, 100_000);
    peer.wait(Duration::from_secs(20));
    peer.receiver.pause(peer.now);
    let let_go = peer.now + Duration::from_secs(1);
    // The session is busy for an hour, and cuts the request before it
    // reads that the owner let go.
    peer.wait(Duration::from_secs(3_600));
    peer.left(7);
    let cut = peer.now;
    peer.receiver.resume(let_go);
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    assert_eq!(peer.receiver.next_deadline(), Some(cut + by + tick));
    peer.wait(by);
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    peer.wait(tick);
    assert_eq!(peer.receiver.expire(peer.now), Err(Close::ReplyLate { id }));
}

/// Transition 15. Dropping a delivered message's charge releases exactly what it
/// declared, on whatever thread drops it, once.
///
/// Red edit: release in `Open::deliver` as well.
#[test]
fn transition_15_dropping_a_charge_releases_it() {
    let mut peer = Peer::established();
    let (_, bulk) = delivered(peer.open(LAST, 1, BULK, 5_000, 5_000));
    let (_, ask) = delivered(peer.open(LAST, 2, ASK, 700, 700));
    assert_eq!(peer.started(), 5_700, "charged until the owner is done");
    std::thread::spawn(move || drop(bulk))
        .join()
        .expect("dropped");
    assert_eq!(peer.started(), 700);
    drop(ask);
    assert_eq!(peer.started(), 0);
}

/// Transition 16. The session's end releases everything it holds: open messages, open
/// replies and requests still waiting. What an owner holds stays charged
/// until the owner drops it.
///
/// Red edit: keep the session's state beside its cause on a close.
#[test]
fn transition_16_the_end_releases_everything() {
    let mut peer = Peer::established();
    let (_, held) = delivered(peer.open(LAST, 1, ASK, 700, 700));
    admitted(&peer.open(NONE, 2, BULK, 5_000, FLOOR));
    peer.asked(7, ASK, 1_000);
    peer.asked(8, ASK, 3_000);
    admitted(&peer.open(REPLY, 7, ANSWER, 900, FLOOR));
    assert_eq!((peer.started(), peer.requested()), (5_700, 3_900));
    peer.more(NONE, 99, FLOOR).expect_err("closes");
    assert_eq!((peer.started(), peer.requested()), (700, 0));
    let started = Arc::clone(&peer.receiver.started);
    drop(peer);
    assert_eq!(started.charged(), 700);
    drop(held);
    assert_eq!(started.charged(), 0);
}

/// A cell that fails two checks closes under the earlier. Each case fails
/// its own check and every later one it can.
///
/// Red edit: move any check past its neighbour in `Session::cell` or
/// `Session::admit`.
#[test]
fn a_cell_closes_under_the_first_check_it_fails() {
    // 1 before 3: a short cell that opens an open id.
    // 3 before 4: an open id under an unknown command.
    // 4 before 5: a reply command, longer than any cap; and the handshake
    // again, longer than its cap.
    // 5 before 6: over its cap, with its command unfinished.
    // 6 before 12: its command unfinished, and past its declared length.
    let over = BULK_CAP + 1;
    let cases: [(u8, u32, Command, u32, usize); 6] = [
        (1, 1, UNKNOWN, over, 0),
        (3, 1, UNKNOWN, over, FLOOR),
        (4, 2, ANSWER, u32::MAX, FLOOR),
        (4, 2, HELLO, HELLO_CAP + 1, FLOOR),
        (5, 2, BULK, over, FLOOR),
        (6, 2, BULK, 100, FLOOR),
    ];
    for (transition, id, command, declared, payload) in cases {
        let mut peer = Peer::established();
        admitted(&peer.open(NONE, 1, BULK, BULK_CAP, FLOOR));
        let cause = peer
            .open(NONE, id, command, declared, payload)
            .expect_err("closes");
        assert_eq!(cause.transition(), transition, "{cause}");
    }

    // 9's command before its size.
    let mut peer = Peer::established();
    peer.asked(7, ASK, 10);
    let event = peer.open(REPLY | LAST, 7, TIP, 11, 12);
    let cause = closed(&mut peer, event, 9);
    assert!(matches!(cause, Close::WrongReply { .. }));
    // 9 before 12.
    let mut peer = Peer::established();
    peer.asked(7, ASK, 10);
    let event = peer.open(REPLY | LAST, 7, ANSWER, 11, 12);
    let cause = closed(&mut peer, event, 9);
    assert!(matches!(cause, Close::OverEntitled { .. }));
    // The clocks before the cell: a late, malformed cell.
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, BULK, 600, FLOOR));
    peer.wait(second_by() * 2);
    let event = peer.raw(&[0, 0, 0]);
    closed(&mut peer, event, 13);
}

/// A share that shrinks under what is charged closes nothing: the open
/// message runs on under the cap it was admitted at, and the next is
/// judged by its own command's cap.
///
/// Red edit: close on `set_caps` when the account is over the share.
#[test]
fn a_smaller_share_closes_nothing() {
    let mut peer = Peer::established();
    admitted(&peer.open(NONE, 1, TIP, TIP_CAP, FLOOR));
    peer.receiver.set_caps(TABLE.in_force(|()| cap(1)));
    let share = TABLE.in_force(|()| cap(1)).share().bytes();
    assert_eq!(peer.receiver.share().map(Share::bytes), Some(share));
    assert!(peer.started() > share);
    appended(&peer.more(NONE, 1, FLOOR));
    admitted(&peer.open(NONE, 2, BULK, 600, FLOOR));
    let event = peer.open(NONE, 3, TIP, 2, FLOOR);
    closed(&mut peer, event, 5);
}

/// A reply may open only once its request's last cell is cut: until then
/// the peer cannot have read what it answers, and the session closes with
/// a cause of its own (Rick, 2026-12-26, `LO-Q1`). Once it has left, the
/// same reply is taken, and brings back the request's key and place.
///
/// Red edit: in `RequestTable::open`, answer a leaving entry as one not
/// in the table (`Close::Unrequested`).
#[test]
fn a_reply_before_its_request_has_left_closes() {
    let id = MessageId::new(7);
    let mut peer = Peer::established();
    peer.leaving(7, ASK, 1_000);
    let event = peer.open(REPLY | LAST, 7, ANSWER, 10, 10);
    let cause = closed(&mut peer, event, 10);
    assert_eq!(cause, Close::ReplyBeforeAsked { id });

    let mut peer = Peer::established();
    peer.leaving(7, ASK, 1_000);
    peer.left(7);
    let (message, _) = delivered(peer.open(REPLY | LAST, 7, ANSWER, 10, 10));
    assert_eq!(message.id, id);
}

/// A request's reply deadline starts when its last cell is cut, not when
/// it was handed over: while it leaves, its send deadline holds it and the
/// receive side runs none for it (Rick, 2026-12-26, `LO-Q1`).
///
/// Red edit: in `Receiver::left`, arm the deadline from the clock's start
/// (`session.clock.at(START)`) for `session.clock.at(now)`.
#[test]
fn a_replys_deadline_starts_when_its_request_has_left() {
    let tick = Duration::from_nanos(1);
    let by = whole_by(5_000);
    let mut peer = Peer::established();
    peer.leaving(7, FETCH, 5_000);
    assert_eq!(peer.receiver.next_deadline(), None, "leaving: none runs");
    assert_eq!(peer.requested(), 5_000, "charged from the hand-over");
    let held = by + Duration::from_secs(5);
    peer.wait(held);
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    peer.left(7);
    assert_eq!(
        peer.receiver.next_deadline(),
        Some(START + held + by + tick)
    );
    peer.wait(by);
    assert_eq!(peer.receiver.expire(peer.now), Ok(()));
    peer.wait(tick);
    assert_eq!(
        peer.receiver.expire(peer.now),
        Err(Close::ReplyLate {
            id: MessageId::new(7)
        })
    );
}

/// R is the sum of every request command's room, the handshake's left out,
/// and N is K and R.
///
/// Red edit: count the handshake's one request in `CommandTable::r`, or
/// leave R out of `CapsInForce::turns`.
#[test]
fn r_is_the_sum_of_each_request_commands_room() {
    const R: usize = TABLE.r();
    assert_eq!(R, ASKS + FETCHES);
    assert_eq!(caps().r(), R);
    assert_eq!(caps().turns(), caps().k() + R);
    assert_eq!(TABLE.in_flight(ASK), Some(ASKS));
    assert_eq!(TABLE.in_flight(HELLO), Some(1));
    assert_eq!(TABLE.in_flight(BULK), None);
}

/// A command that asks for nothing is not a request: the table makes no
/// [`Request`] of it, so it cannot be registered as one.
///
/// Red edit: in `CommandTable::request`, make one of every command of the
/// table, answered by itself.
#[test]
fn a_notice_or_a_reply_is_not_a_request() {
    for command in [BULK, ANSWER, UNKNOWN] {
        assert_eq!(TABLE.request(command), None, "{}", command.get());
    }
    let ask = TABLE.request(ASK).expect("a request");
    assert_eq!((ask.command(), ask.answer()), (ASK, ANSWER));
    let fetch = TABLE.request(FETCH).expect("a request");
    assert_eq!(fetch.answer(), TIP);
}

/// A reply's deadline is the link layer's, from what its request entitles:
/// that many bytes at an N-th of the link's rate, and the allowance. No
/// caller gives it.
///
/// Red edit: read the reply's deadline at the whole link's rate.
#[test]
fn a_replys_deadline_is_its_entitled_size_at_an_nth_of_the_rate() {
    let mut peer = Peer::established();
    peer.asked(7, ASK, 81_920);
    let n = u64::try_from(turns()).expect("fits");
    let by = Duration::from_secs(81_920 * n / LINK_FLOOR_RATE) + DEADLINE_ALLOWANCE;
    assert_eq!(by, whole_by(81_920));
    assert_eq!(
        peer.receiver.next_deadline(),
        Some(START + by + Duration::from_nanos(1))
    );
}

/// A stream cut anywhere is read the same: `Incomplete` takes nothing, and
/// two cells in one buffer are two events.
#[test]
fn a_stream_is_read_cell_by_cell_however_it_is_cut() {
    let header = MessageHeader {
        command: ASK,
        declared: Declared::new(3),
    };
    let body = [&header.encode()[..], &[1, 2, 3]].concat();
    let one = cell_bytes(OPEN | LAST, 1, &body);
    let two = [one.clone(), one.clone()].concat();
    let mut receiver = Receiver::<u32>::new(caps(), START);
    receiver.establish();
    for cut in 0..one.len() {
        assert!(matches!(
            receiver.receive(START, &one[..cut]),
            Ok(Received::Incomplete)
        ));
    }
    let mut rest = &two[..];
    for _ in 0..2 {
        let Ok(Received::Cell { event, rest: after }) = receiver.receive(START, rest) else {
            panic!("a cell");
        };
        let (message, _) = delivered(Ok(event));
        assert_eq!(message.payload, [1, 2, 3]);
        rest = after;
    }
    assert!(rest.is_empty());
}

/// Memory follows the bytes that arrive, not the length declared, and never
/// passes it.
///
/// Red edit: reserve the declared length at admission, or let the buffer
/// double past it.
#[test]
fn a_buffer_grows_with_what_arrives_and_never_past_what_was_declared() {
    let mut peer = Peer::established();
    let whole = usize::try_from(BULK_CAP).expect("fits");
    admitted(&peer.open(NONE, 1, BULK, BULK_CAP, FLOOR));
    let mut arrived = FLOOR;
    let capacity = |peer: &Peer| {
        let session = peer.receiver.session.as_ref().expect("open");
        session.started[&MessageId::new(1)].payload.capacity()
    };
    assert_eq!(capacity(&peer), FLOOR);
    while arrived + 9_000 < whole {
        appended(&peer.more(NONE, 1, 9_000));
        arrived += 9_000;
        assert!(capacity(&peer) <= (2 * arrived).min(whole));
    }
    let (message, _) = delivered(peer.more(LAST, 1, whole - arrived));
    assert_eq!(message.payload.capacity(), whole);
}

/// The largest cell there is, as one whole message.
#[test]
fn a_full_cell_is_one_message() {
    let mut peer = Peer::established();
    let most = u32::try_from(MAX_ONE_CELL_PAYLOAD).expect("fits");
    let (message, _) = delivered(peer.open(LAST, 1, BULK, most, MAX_ONE_CELL_PAYLOAD));
    assert_eq!(message.payload.len() + MESSAGE_HEADER_LEN, MAX_CELL_BODY);
}
