// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The session's inbox, and the doors its owners reach it through
//! (`SESSION_OWNER_ROUND.md`, `LO-3`).
//!
//! An owner never touches a session's state. It holds tokens the session
//! gave it (a place, the window token, a request to answer, a lease) and
//! each token's one verb posts a message to the session's inbox, which the
//! session's task serves. Every message spends or returns a token, so the
//! inbox holds one message for each token there can be ([`SESSION_INBOX`])
//! and a send never waits. A send that finds it full is a fault of this
//! node's own count: the session closes with `InboxOverrun` (28), and
//! nothing panics. A send to a session that has ended is taken and
//! dropped: the owner hears the end once, by its `on_closed`.
//!
//! The session is generic over its owners' keys ([`Asks`]); a door is not.
//! Each owner holds its tokens through a door that names its own key type
//! only, so an owner's code never names the other owner's.

use std::sync::Arc;
use std::time::Duration;

use shekyl_levin::{Command, LINK_COMMANDS};
use shekyl_link::{Place, Request};
use shekyl_transport_layer::{CloseCause, CloseKind, SocketId};
use tokio::sync::mpsc;

use crate::handle::Control;
use crate::link::{Owed, Under};

/// The keys a session's two asking owners register their requests with.
/// The composition names both; the session hands each back with its
/// answer and reads neither (`LO-2`).
pub trait Asks: Send + Sync + 'static {
    /// Chain sync's key.
    type Sync: Send + Sync + 'static;
    /// The relay's key.
    type Relay: Send + Sync + 'static;
    /// The relay's part of each session, on the session's task
    /// ([`crate::RelayOwner::Intake`]).
    type RelayIntake: Send + Sync + 'static;
}

/// The key the relay knows a stem by: given with the stem, and back with
/// its verdict (`LO-5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StemKey(u64);

impl StemKey {
    /// The key numbered `key`.
    #[must_use]
    pub const fn new(key: u64) -> Self {
        Self(key)
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The key chain sync knows a 2015 by: given with the bundle, and back
/// with its place, sent or "not taken", so the owner learns which bundle
/// a place carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BundleKey(u64);

impl BundleKey {
    /// The key numbered `key`.
    #[must_use]
    pub const fn new(key: u64) -> Self {
        Self(key)
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Which notice a place was spent on. Each variant is a notice an owner
/// can hand over, so the place comes back to that owner and no other pair
/// can be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeldNotice {
    /// 2002.
    Fluff,
    /// 2008.
    CompactBlock,
    /// 2015, by the key its owner handed it over with.
    Bundle(BundleKey),
    /// 2019, by the key its owner handed it over with.
    Stem(StemKey),
}

impl HeldNotice {
    /// The command the notice is.
    pub(crate) const fn command(self) -> Command {
        match self {
            Self::Fluff => Command::NewTransactions,
            Self::CompactBlock => Command::NewCompactBlock,
            Self::Bundle(_) => Command::NewBundle,
            Self::Stem(_) => Command::StemTransaction,
        }
    }
}

/// The session's own requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Own {
    /// This node's 1001.
    Handshake,
    /// This session's own 1002.
    TimedSync,
}

/// The key a request is registered with: the session's own, or one of an
/// owner's.
#[derive(Debug)]
pub(crate) enum Ask<A: Asks> {
    Own(Own),
    Sync(A::Sync),
    Relay(A::Relay),
}

/// One message an owner posts, beside a request.
#[derive(Debug)]
pub(crate) enum Hand {
    /// A notice in `place`.
    Notice {
        place: Place,
        notice: HeldNotice,
        payload: Arc<[u8]>,
    },
    /// A stem for the carrier to send by windows, in both of 2019's places.
    Carry {
        places: [Place; 2],
        payload: Arc<[u8]>,
        key: StemKey,
    },
    /// An answer to a peer's request, into the place it took.
    Answer {
        owed: Owed,
        command: Command,
        payload: Arc<[u8]>,
        under: Under,
    },
    /// The relay's window token, spent at its tick: the window carries the
    /// stem `stem`, or dummies.
    Window { stem: Option<StemKey> },
    /// The relay gives up the carried stem `key`.
    GiveUp(StemKey),
    /// An owner let a delivered message go at `at`.
    LeaseEnd { at: Duration },
}

/// A request an owner posts, in its place, with its key.
#[derive(Debug)]
pub(crate) struct AskHand<K> {
    pub(crate) place: Place,
    pub(crate) request: Request,
    pub(crate) payload: Arc<[u8]>,
    /// What its answer is entitled to.
    pub(crate) answer: Under,
    pub(crate) key: K,
}

impl<K> AskHand<K> {
    fn keyed<J>(self, key: impl FnOnce(K) -> J) -> AskHand<J> {
        let Self {
            place,
            request,
            payload,
            answer,
            key: k,
        } = self;
        AskHand {
            place,
            request,
            payload,
            answer,
            key: key(k),
        }
    }
}

/// One message in a session's inbox.
pub(crate) enum Inbox<A: Asks> {
    Hand(Hand),
    Ask(AskHand<Ask<A>>),
}

/// The hand-overs owners may post at once: one for each place of a
/// command an owner starts (every command but 1001 and 1002).
const fn owner_hand_overs() -> usize {
    let mut sum = 0;
    let mut i = 0;
    while i < Command::ALL.len() {
        let command = Command::ALL[i];
        if !matches!(command, Command::Handshake | Command::TimedSync) {
            if let Some(room) = LINK_COMMANDS.started_room(command.link()) {
                sum += room;
            }
        }
        i += 1;
    }
    sum
}

/// The answers owners may post at once: one for each reply this node may
/// owe, less the session's own answers to 1001 and 1002, which it makes
/// on its own task.
const fn owner_answers() -> usize {
    let mut sum = 0;
    let mut i = 0;
    while i < Command::ALL.len() {
        let command = Command::ALL[i];
        if !matches!(command, Command::Handshake | Command::TimedSync) {
            sum += LINK_COMMANDS.owed(command.link());
        }
        i += 1;
    }
    sum
}

/// How many messages a session's inbox holds (Rick, 2026-12-26, `LO-3`):
/// each owner hand-over, each owner answer, the one window token, the one
/// lease's end, and one carried stem given up, which can cross with its
/// places coming back. Every message spends or returns one of these.
pub const SESSION_INBOX: usize = owner_hand_overs() + owner_answers() + 1 + 1 + 1;
const _: () = assert!(owner_hand_overs() == 18);
const _: () = assert!(owner_answers() == 10);
const _: () = assert!(SESSION_INBOX == 31);

/// What an owner's token reaches its session through. A door erases the
/// session's key types.
pub(crate) trait Door: Send + Sync {
    /// The session.
    fn id(&self) -> SocketId;
    /// Post `hand`.
    fn hand(&self, hand: Hand);
    /// A token was dropped unspent: on a live session, this node's own
    /// close (`LO-1`); on a session that has ended, nothing.
    fn dropped(&self);
    /// The engine clock's now, as the link layer counts it.
    fn now(&self) -> Duration;
}

/// A door that also takes requests keyed `K`.
pub(crate) trait KeyDoor<K>: Door {
    /// Post `ask`.
    fn ask(&self, ask: AskHand<K>);
}

/// A session's door, as the session makes it.
pub(crate) struct SessionDoor<A: Asks> {
    id: SocketId,
    inbox: mpsc::Sender<Inbox<A>>,
    control: Arc<dyn Control>,
}

impl<A: Asks> SessionDoor<A> {
    /// A door for session `id` and the inbox it feeds.
    pub(crate) fn open(
        id: SocketId,
        control: Arc<dyn Control>,
    ) -> (Arc<Self>, mpsc::Receiver<Inbox<A>>) {
        let (inbox, received) = mpsc::channel(SESSION_INBOX);
        (Arc::new(Self { id, inbox, control }), received)
    }

    /// Post `message`. A full inbox closes the session
    /// ([`CloseKind::InboxOverrun`]); a closed one is a session that has
    /// ended, and the message is dropped.
    pub(crate) fn post(&self, message: Inbox<A>) {
        match self.inbox.try_send(message) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::error!(id = ?self.id, "a session's inbox was full; closing");
                self.control
                    .close(self.id, CloseCause::new(CloseKind::InboxOverrun));
            }
        }
    }
}

impl<A: Asks> Door for SessionDoor<A> {
    fn id(&self) -> SocketId {
        self.id
    }

    fn hand(&self, hand: Hand) {
        self.post(Inbox::Hand(hand));
    }

    fn dropped(&self) {
        if !self.inbox.is_closed() {
            self.control
                .close(self.id, CloseCause::new(CloseKind::LocalClose));
        }
    }

    fn now(&self) -> Duration {
        self.control.now()
    }
}

/// A session's door as chain sync holds it.
pub(crate) struct SyncDoor<A: Asks>(pub(crate) Arc<SessionDoor<A>>);

/// A session's door as the relay holds it.
pub(crate) struct RelayDoor<A: Asks>(pub(crate) Arc<SessionDoor<A>>);

macro_rules! door_as {
    ($door:ident, $arm:ident, $key:ident) => {
        impl<A: Asks> Door for $door<A> {
            fn id(&self) -> SocketId {
                self.0.id()
            }

            fn hand(&self, hand: Hand) {
                self.0.hand(hand);
            }

            fn dropped(&self) {
                self.0.dropped();
            }

            fn now(&self) -> Duration {
                self.0.now()
            }
        }

        impl<A: Asks> KeyDoor<A::$key> for $door<A> {
            fn ask(&self, ask: AskHand<A::$key>) {
                self.0.post(Inbox::Ask(ask.keyed(Ask::$arm)));
            }
        }
    };
}

door_as!(SyncDoor, Sync, Sync);
door_as!(RelayDoor, Relay, Relay);

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A session layer that records the closes it is asked for.
    #[derive(Default)]
    struct Closes(Mutex<Vec<CloseKind>>);

    impl Control for Closes {
        fn close(&self, _id: SocketId, cause: CloseCause) {
            self.0.lock().expect("closes").push(cause.kind());
        }

        fn now(&self) -> Duration {
            Duration::ZERO
        }

        fn held(&self, _command: Command, _held: Duration) {}
    }

    struct Keys;

    impl Asks for Keys {
        type Sync = ();
        type Relay = ();
        type RelayIntake = ();
    }

    fn door() -> (
        Arc<SessionDoor<Keys>>,
        mpsc::Receiver<Inbox<Keys>>,
        Arc<Closes>,
    ) {
        let closes = Arc::new(Closes::default());
        let control: Arc<dyn Control> = Arc::clone(&closes) as Arc<dyn Control>;
        let (door, inbox) = SessionDoor::open(SocketId::from_ffi(7).expect("an id"), control);
        (door, inbox, closes)
    }

    fn closes(closes: &Closes) -> Vec<CloseKind> {
        closes.0.lock().expect("closes").clone()
    }

    // The inbox holds one message for each token there can be. One more
    // is this node's own count gone wrong: the session closes as an
    // overrun (28), and nothing waits or panics (Rick, 2026-12-26,
    // `LO-3`).
    //
    // Red edit: in `SessionDoor::post`, drop a message that finds the
    // inbox full. Nothing closes.
    #[test]
    fn a_full_inbox_closes_the_session_as_an_overrun() {
        let (door, _inbox, closed) = door();
        for _ in 0..SESSION_INBOX {
            door.hand(Hand::LeaseEnd { at: Duration::ZERO });
        }
        assert!(
            closes(&closed).is_empty(),
            "the inbox holds {SESSION_INBOX}"
        );
        door.hand(Hand::LeaseEnd { at: Duration::ZERO });
        assert_eq!(closes(&closed), vec![CloseKind::InboxOverrun]);
    }

    // A message to a session that has ended is taken and dropped, and a
    // token dropped there closes nothing: the owner hears the end once,
    // by its `on_closed`.
    //
    // Red edit: in `SessionDoor::dropped`, close whether or not the inbox
    // is closed. A close is asked for.
    #[test]
    fn a_session_that_has_ended_takes_and_drops() {
        let (door, inbox, closed) = door();
        drop(inbox);
        door.hand(Hand::LeaseEnd { at: Duration::ZERO });
        door.dropped();
        assert!(closes(&closed).is_empty());
    }

    // A token dropped unspent on a live session closes it as this node's
    // own close (`LO-1`).
    //
    // Red edit: in `SessionDoor::dropped`, do nothing.
    #[test]
    fn a_token_dropped_on_a_live_session_closes_it() {
        let (door, _inbox, closed) = door();
        door.dropped();
        assert_eq!(closes(&closed), vec![CloseKind::LocalClose]);
    }
}
