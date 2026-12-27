// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's task (brief §7.1–§7.7).
//!
//! The task owns the receive half, the bytes it has not parsed, the
//! session's link state, its inbox and its timing-engine owner. It is the
//! one writer of the session's state: `Handshaking` until the handshake
//! completes in the direction the connection was made, `Established` until
//! an end is recorded, then gone. Nothing else reaches the link state:
//! there is no lock around it (`SESSION_OWNER_ROUND.md`, `LO-3`).
//!
//! It reads cells through the session's link (`shekyl_link::Receiver`),
//! which admits a message under its command's cap, holds a reply to the
//! request it answers, and closes the session when a message or a reply is
//! late (`LINK_LAYER_LAYOUT.md` §5). Every whole message goes through one
//! `match` over its command, or over the key of the request it answers;
//! what the link layer admitted and the state does not accept is a form
//! failure and closes the session.
//!
//! Owners reach the session through its inbox: a hand-over, an answer,
//! the window token, a stem given up, a lease's end. The task serves the
//! inbox at every wait, so a hand-over or an answer is served while an
//! owner holds a delivered message (`LO-4`).
//!
//! One delivered message is held at a time (`SESSION_QUEUE_DEPTH` = 1). A
//! message the layer handles itself is done with at once; a message an
//! owner handles travels with its [`Taken`], the lease, and the next cell
//! is parsed when the lease's end comes back. While the lease is held the
//! link's deadlines do not run: the wait is this node's.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use shekyl_capped_stream::Session;
use shekyl_levin::{
    Command, CoreSyncData, PortableMap, TimedSyncRequest, TimedSyncResponse, TipCaps,
};
use shekyl_link::{Charge, Message, Place};
use shekyl_timing_engine::{Clock, OwnerClass};
use shekyl_transport_layer::{ConnectorId, DialEnd, SocketId, StreamEnd};
use tokio::sync::{mpsc, oneshot, Notify};

use crate::door::{
    Ask, AskHand, Asks, Door, Hand, Inbox, KeyDoor, NoticeKey, Own, RelayDoor, SessionDoor,
    StemKey, SyncDoor,
};
use crate::handle::{Control, Established};
use crate::handshake;
use crate::layer::{DialAim, DialOutcome, Shared, Typed};
use crate::link::{
    self, request_of, under, Back, LinkState, Owed, Read, Refused, Under, Unread, Untaken,
};
use crate::nonce::{InFlightNonce, NonceTake};
use crate::owners::{Answered, ClaimCarrier, ProbeArrival, SyncInbound, Taken};
use crate::place::{
    Handed, NoticeKind, NoticePlace, RelayPlace, RelayPlaces, RequestKind, RequestPlace,
    StemVerdict, SyncPlace, SyncPlaces, WindowToken,
};
use crate::route::{self, Phase, Route, Unrouted};
use crate::timing::{after, ticks, Deadlines, Due};

/// Which direction the connection was made, and what the outbound side
/// carries until its response arrives.
pub(crate) enum Role {
    Inbound,
    Outbound {
        /// The 1001 request's payload.
        request: Vec<u8>,
        /// The caps at the tip `request` advertises.
        advertised: TipCaps,
        nonce: InFlightNonce,
        aim: DialAim,
        reply: oneshot::Sender<Result<DialOutcome, DialEnd>>,
    },
}

impl Role {
    /// Whose form a close judges while this role's handshake is open.
    const fn phase(&self) -> Phase {
        match self {
            Self::Inbound => Phase::Accepted,
            Self::Outbound { .. } => Phase::Dialing,
        }
    }
}

enum State {
    Handshaking(Role),
    Established(Established),
    /// A form failure, a deadline, or the peer's end was observed in the
    /// task: the end is recorded and the task is leaving.
    Closing,
}

/// Why the read loop stopped.
enum Stop {
    /// The layer recorded an end; the task was told.
    Told,
    /// The task observed the end itself.
    Observed(DialEnd),
}

/// The tips a session advertised that its peer's relay gate may still be
/// sending against (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5).
///
/// Every advertisement (the handshake, the answer to the peer's 1002, this
/// session's own 1002) is held until the response to the first 1002 this
/// session sends after it. Messages on a session arrive in order, so the
/// peer answers that 1002 only after reading the advertisement, and what
/// it sent against an older tip has arrived by then. A 1002 already
/// outstanding when a tip is advertised does not release it: the peer may
/// answer it before reading the newer one. The floor is the largest
/// advertisement not yet released. A floor can stay up one timed-sync
/// interval longer than the peer needs it; it never drops while a message
/// sent against it can still arrive.
///
/// One own 1002 is outstanding at most (the command table gives 1002 room
/// for one, `REQUESTS_IN_FLIGHT_TIMED_SYNC`), so the held tips fold into
/// three caps and nothing a peer sends grows the state.
#[derive(Debug, Default)]
struct Advertised {
    /// The advertisements sent before the outstanding 1002, or all of them
    /// when none is outstanding, that no response has released.
    held: Option<TipCaps>,
    /// This session's own 1002 while it is outstanding.
    outstanding: Option<OutstandingSync>,
}

/// This session's own 1002, outstanding.
#[derive(Debug)]
struct OutstandingSync {
    /// The caps at the tip it advertised.
    sent: TipCaps,
    /// The advertisements sent after it; its response does not release
    /// them.
    after: Option<TipCaps>,
}

/// The larger of each command's cap in `held` and `caps`.
fn cover(held: Option<TipCaps>, caps: TipCaps) -> TipCaps {
    held.map_or(caps, |held| held.covering(caps))
}

impl Advertised {
    /// The outbound handshake request advertised the tip at `caps`.
    const fn opened(caps: TipCaps) -> Self {
        Self {
            held: Some(caps),
            outstanding: None,
        }
    }

    /// A handshake response, or the answer to the peer's 1002, advertised
    /// the tip at `caps`.
    fn advertise(&mut self, caps: TipCaps) {
        match &mut self.outstanding {
            Some(sync) => sync.after = Some(cover(sync.after, caps)),
            None => self.held = Some(cover(self.held, caps)),
        }
    }

    /// This session's own 1002 advertised the tip at `caps`.
    fn timed_sync_sent(&mut self, caps: TipCaps) {
        let replaced = self.outstanding.replace(OutstandingSync {
            sent: caps,
            after: None,
        });
        // Never reached while the table gives 1002 room for one. A
        // replaced 1002's tips were sent before this one, so they are held
        // until this one's response.
        if let Some(sync) = replaced {
            self.held = Some(cover(self.held, cover(sync.after, sync.sent)));
        }
    }

    /// The response to this session's own 1002 arrived: the tips sent
    /// before it are released, and it and those sent after it stay.
    fn timed_sync_answered(&mut self) {
        if let Some(sync) = self.outstanding.take() {
            self.held = Some(cover(sync.after, sync.sent));
        }
    }

    /// The caps a session reads under at this node's tip caps `now`.
    fn floor(&self, now: TipCaps) -> TipCaps {
        let held = cover(self.held, now);
        self.outstanding
            .as_ref()
            .map_or(held, |sync| cover(sync.after, sync.sent).covering(held))
    }
}

/// What a session's task starts with.
pub(crate) struct Start {
    pub(crate) id: SocketId,
    pub(crate) connector: ConnectorId,
    pub(crate) session: Session,
    pub(crate) gap: Option<oneshot::Sender<()>>,
    pub(crate) stop: Arc<Notify>,
    pub(crate) role: Role,
}

/// The session task. Runs until an end is recorded or observed; then the
/// row is taken out and the owners told, once.
pub(crate) async fn run<C: Clock + Clone + Send + Sync + 'static, A: Asks>(
    shared: Arc<Shared<C>>,
    owners: Arc<Typed<A>>,
    start: Start,
) {
    let Start {
        id,
        connector,
        session,
        gap,
        stop,
        role,
    } = start;
    let (fallback, left) = {
        let mut task = match Task::start(&shared, &owners, id, connector, session, gap, role) {
            Ok(task) => task,
            Err(role) => {
                // No timing-engine owner: the daemon is stopping.
                let end = DialEnd::local_close_after_channel();
                shared.close(id, end);
                let (facts, end) = shared.finish(id, end);
                owners.closed(&facts, end);
                if let Role::Outbound { reply, .. } = role {
                    answer(reply.send(Err(end)));
                }
                return;
            }
        };
        let stop = match task.serve(&stop).await {
            Stop::Told => DialEnd::local_close_after_channel(),
            Stop::Observed(end) => end,
        };
        (stop, std::mem::replace(&mut task.state, State::Closing))
    };
    // The task, its inbox and its link state are gone: every token an
    // owner still holds on the session now drops to nothing.
    let (facts, end) = shared.finish(id, fallback);
    owners.closed(&facts, end);
    // A dial whose handshake never completed learns the row's end.
    if let State::Handshaking(Role::Outbound { reply, .. }) = left {
        answer(reply.send(Err(end)));
    }
    tracing::debug!(
        id = ?facts.id,
        connector = ?facts.connector(),
        established = facts.established,
        cause = ?end.cause().kind(),
        "session finished"
    );
}

/// A delivered message an owner holds.
struct Lease {
    command: Command,
    since: Duration,
}

struct Task<'a, C: Clock + Clone, A: Asks> {
    shared: &'a Arc<Shared<C>>,
    owners: &'a Arc<Typed<A>>,
    id: SocketId,
    session: Session,
    /// The session's link state, this task's alone.
    link: LinkState<Ask<A>>,
    /// The places for the messages this node starts that no owner holds:
    /// the session's own, and the owners' until the session is
    /// established.
    places: BTreeMap<Command, Vec<Place>>,
    /// The session's door, and its inbox.
    door: Arc<SessionDoor<A>>,
    inbox: mpsc::Receiver<Inbox<A>>,
    /// The tips this session advertised that the peer's relay gate may
    /// still decide by (§18.5): the link never admits under less than
    /// their caps.
    advertised: Advertised,
    deadlines: Deadlines<C>,
    gap: Option<oneshot::Sender<()>>,
    state: State,
    connector: ConnectorId,
    /// Bytes the transport delivered that are not parsed yet: the rest of
    /// a frame after the message an owner holds, or the start of a cell.
    unread: Unread,
    /// The delivered message an owner holds, while it holds it: the
    /// session reads nothing more until its lease ends.
    lease: Option<Lease>,
}

impl<'a, C: Clock + Clone + Send + Sync + 'static, A: Asks> Task<'a, C, A> {
    fn start(
        shared: &'a Arc<Shared<C>>,
        owners: &'a Arc<Typed<A>>,
        id: SocketId,
        connector: ConnectorId,
        session: Session,
        gap: Option<oneshot::Sender<()>>,
        role: Role,
    ) -> Result<Self, Role> {
        let Ok(owner) = shared.timing.register(OwnerClass::TimedSync) else {
            return Err(role);
        };
        let advertised = match &role {
            Role::Outbound { advertised, .. } => Advertised::opened(*advertised),
            Role::Inbound => Advertised::default(),
        };
        let deadlines = Deadlines::new(owner);
        let caps = advertised.floor(shared.tip.borrow().caps);
        let (link, places) = LinkState::open(caps, link::at(deadlines.now()), &session.send_half());
        let control: Arc<dyn Control> = Arc::clone(shared) as Arc<dyn Control>;
        let (door, inbox) = SessionDoor::open(id, control);
        Ok(Self {
            shared,
            owners,
            id,
            session,
            link,
            places,
            door,
            inbox,
            advertised,
            deadlines,
            gap,
            state: State::Handshaking(role),
            connector,
            unread: Unread::default(),
            lease: None,
        })
    }

    /// The tip caps this session reads under (`ARCHIVAL_SETTLEMENT_WRITER.md`
    /// §18.5): those at this node's tip now, and never less than those at
    /// any tip it advertised that the peer may still be sending against
    /// ([`Advertised`]).
    ///
    /// The caps at a tip cover every block within the reorg cap below its
    /// successor, so a tip that moved forward still covers a block sent
    /// against the one before it. A reorg onto a shorter chain does not:
    /// the caps drop at once, while the peer's relay gate still holds the
    /// higher tip this session advertised and sends that chain's blocks.
    /// Only this node's own tips set the floor; nothing a peer or a side
    /// branch says raises it.
    fn tip_caps(&self) -> TipCaps {
        self.advertised.floor(self.shared.tip.borrow().caps)
    }

    /// The engine clock's now, as the link layer counts it.
    fn link_now(&self) -> Duration {
        link::at(self.deadlines.now())
    }

    /// Move the cells that are due into the connector's queue, give back
    /// what came back, and arm the wakes for the link's first deadline
    /// and the send scheduler's next instant as they stand.
    fn arm_link(&mut self) {
        let now = self.link_now();
        let pumped = self.link.pump(now);
        for back in pumped.back {
            self.deliver(back);
        }
        let next = self.link.receiver.next_deadline();
        self.deadlines.set_link(next.map(link::tick));
        #[cfg(feature = "harness")]
        self.shared
            .note_send_due(self.id, pumped.due.map(link::tick));
        let send = [pumped.due, pumped.deadline].into_iter().flatten().min();
        self.deadlines.set_send(send.map(link::tick));
    }

    /// Arm the opening deadline and send the opening request, then read
    /// until the session ends.
    async fn serve(&mut self, stop: &Notify) -> Stop {
        let now = self.deadlines.now();
        match &mut self.state {
            State::Handshaking(Role::Inbound) => {
                let within = self.shared.config.handshake_within.get(self.connector);
                self.deadlines.set_handshake(after(now, ticks(within)));
            }
            State::Handshaking(Role::Outbound { request, .. }) => {
                let request = std::mem::take(request);
                // The reply's deadline is the link layer's, from when the
                // request's last cell is cut.
                self.ask(Own::Handshake, &request);
            }
            State::Established(_) | State::Closing => {}
        }
        self.read_loop(stop).await
    }

    /// Send one of the session's own requests, 1001 or 1002, in its own
    /// place: registered and handed to the scheduler in one call. Its
    /// reply is held to the command's own cap. `false` when the place is
    /// out: the one request of the command is still awaited.
    fn ask(&mut self, own: Own, payload: &[u8]) -> bool {
        let (command, under) = match own {
            Own::Handshake => (Command::Handshake, under::HANDSHAKE),
            Own::TimedSync => (Command::TimedSync, under::TIMED_SYNC),
        };
        let Some(place) = self.places.get_mut(&command).and_then(Vec::pop) else {
            return false;
        };
        let now = self.link_now();
        let asked = self.link.request(
            now,
            place,
            request_of(command),
            payload.into(),
            under,
            Ask::Own(own),
        );
        if let Err(untaken) = asked {
            self.untaken(untaken);
            return false;
        }
        true
    }

    /// The scheduler took nothing, and the message cannot be given back
    /// to an owner: the session closes as this node's own close. An id
    /// is never reused, and a request or an answer has no place to wait
    /// in but its own.
    fn untaken(&mut self, untaken: Untaken) {
        tracing::debug!(id = ?self.id, ?untaken, "a message was not taken; closing");
        self.close(DialEnd::local_close_after_channel());
    }

    /// Answer the peer's 1001 or 1002 with `payload`, into the place
    /// `owed` its delivery took: the session's own answer, made here, not
    /// through the inbox (`LO-3`).
    fn answer_own(&mut self, owed: Owed, command: Command, under: Under, payload: &[u8]) -> bool {
        let now = self.link_now();
        match self.link.answer(now, owed, command, payload.into(), under) {
            Ok(()) => true,
            Err(untaken) => {
                self.untaken(untaken);
                false
            }
        }
    }

    async fn read_loop(&mut self, stop: &Notify) -> Stop {
        loop {
            if let State::Closing = self.state {
                return Stop::Told;
            }
            // While an owner holds a delivered message nothing more is
            // parsed: the peer's bytes wait in the stream. The inbox is
            // served all the same.
            if self.lease.is_none() {
                match self.read() {
                    Ok(Some(read)) => {
                        self.arm_link();
                        self.dispatch(read);
                        continue;
                    }
                    Ok(None) => {}
                    Err(stop) => return stop,
                }
            }
            self.arm_link();
            if let State::Closing = self.state {
                return Stop::Told;
            }
            let reading = self.lease.is_none();
            tokio::select! {
                biased;
                () = stop.notified() => return Stop::Told,
                wake = self.deadlines.owner().wait_wake_async() => {
                    if wake.is_err() {
                        // The engine closed: the daemon is stopping.
                        return Stop::Told;
                    }
                    self.on_wake();
                }
                message = self.inbox.recv() => {
                    // The task holds the door, so the inbox never ends
                    // while it runs.
                    if let Some(message) = message {
                        self.serve_inbox(message);
                    }
                }
                () = self.link.turned() => {}
                frame = self.session.recv(), if reading => {
                    let Some(frame) = frame else {
                        // The connector closed the inbound end and
                        // stored what it saw, or nothing.
                        let end = self
                            .session
                            .stored_end()
                            .unwrap_or_else(|| {
                                self.shared.stream_end(self.connector, StreamEnd::PeerClosed)
                            });
                        return Stop::Observed(end);
                    };
                    self.unread.push(frame);
                }
            }
        }
    }

    /// Read until a message is whole or the bytes run out. Before every
    /// parse, not only when bytes arrive: one delivery can carry several
    /// messages, and the tip can move while an owner holds the first, so
    /// the next opening cell, already here, is still judged at the caps in
    /// force when it is parsed.
    fn read(&mut self) -> Result<Option<Read<Ask<A>>>, Stop> {
        let caps = self.tip_caps();
        let now = self.link_now();
        self.link.set_caps(caps);
        match link::read(&mut self.link, now, &mut self.unread) {
            Ok(Read::More) => Ok(None),
            Ok(read) => Ok(Some(read)),
            Err(refused) => {
                tracing::debug!(id = ?self.id, ?refused, "the link layer closes the session");
                self.close(self.refused_end(refused));
                Err(Stop::Told)
            }
        }
    }

    /// One message from an owner: a hand-over, an answer, the window
    /// token, a stem given up, or a lease's end.
    fn serve_inbox(&mut self, message: Inbox<A>) {
        let now = self.link_now();
        let hand = match message {
            Inbox::Ask(AskHand {
                place,
                request,
                payload,
                answer,
                key,
            }) => {
                if let Err(untaken) = self.link.request(now, place, request, payload, answer, key) {
                    self.untaken(untaken);
                }
                return;
            }
            Inbox::Hand(hand) => hand,
        };
        match hand {
            Hand::Notice {
                place,
                command,
                payload,
                key,
            } => {
                let under = under::in_force(command);
                match self.link.start(now, place, command, payload, under, key) {
                    Ok(()) => {}
                    Err((Untaken::IdsSpent, _)) => self.untaken(Untaken::IdsSpent),
                    Err((untaken, place)) => {
                        // A stem's line does not name its session: that is
                        // the stem's successor (`RPC_CHANNEL.md` §6.4).
                        if matches!(key, NoticeKey::Stem(_)) {
                            tracing::debug!(?untaken, "a stem over its cap was not taken");
                        } else {
                            tracing::debug!(id = ?self.id, ?command, ?untaken, "a notice over its cap was not taken");
                        }
                        self.not_taken(command, place, key);
                    }
                }
            }
            Hand::Carry {
                places,
                payload,
                key,
            } => {
                let under = under::in_force(Command::StemTransaction);
                match self.link.carry(now, places, payload, under, key) {
                    Ok(()) => {}
                    Err((Untaken::IdsSpent, _)) => self.untaken(Untaken::IdsSpent),
                    Err((untaken, [first, second])) => {
                        // The line does not name the session, the stem's
                        // successor (`RPC_CHANNEL.md` §6.4).
                        tracing::debug!(?untaken, "a carried stem over its cap was not taken");
                        self.verdict(key, StemVerdict::NotSent, first, Some(second));
                    }
                }
            }
            Hand::Answer {
                owed,
                command,
                payload,
                under,
            } => {
                if let Err(untaken) = self.link.answer(now, owed, command, payload, under) {
                    tracing::debug!(id = ?self.id, ?command, ?untaken, "an answer over its cap; closing");
                    self.close(DialEnd::local_close_after_channel());
                }
            }
            Hand::Window { stem } => {
                let windowed = self.link.window(now, stem);
                if let Some(back) = windowed.back {
                    self.deliver(back);
                }
                if let State::Established(session) = &self.state {
                    let token = WindowToken::new(self.relay_door());
                    self.owners.relay.returned(
                        session,
                        RelayPlace::Window {
                            token,
                            outcome: windowed.outcome,
                        },
                    );
                }
            }
            Hand::GiveUp(key) => {
                if let Some(gave_up) = self.link.give_up(now, key) {
                    if gave_up.opened {
                        // The peer holds a message that will not end.
                        self.close(DialEnd::local_close_after_channel());
                    }
                    self.verdict(key, StemVerdict::NotSent, gave_up.first, gave_up.second);
                }
            }
            Hand::LeaseEnd { at } => {
                if let Some(Lease { command, since }) = self.lease.take() {
                    // The deadlines run again from the instant the owner
                    // let the message go.
                    self.link.receiver.resume(at);
                    self.shared.held(command, at.saturating_sub(since));
                }
            }
        }
    }

    /// The door chain sync holds its tokens through.
    fn sync_door(&self) -> Arc<SyncDoor<A>> {
        Arc::new(SyncDoor(Arc::clone(&self.door)))
    }

    /// The door the relay holds its tokens through.
    fn relay_door(&self) -> Arc<RelayDoor<A>> {
        Arc::new(RelayDoor(Arc::clone(&self.door)))
    }

    /// A notice over its cap, back to its owner "not taken".
    fn not_taken(&mut self, command: Command, place: Place, key: NoticeKey) {
        let State::Established(session) = &self.state else {
            return;
        };
        let (sync, relay) = (&self.owners.sync, &self.owners.relay);
        match (command, key) {
            (_, NoticeKey::Stem(key)) => {
                let places = vec![NoticePlace::new(place, self.relay_door())];
                relay.returned(
                    session,
                    RelayPlace::Stem {
                        key,
                        verdict: StemVerdict::NotSent,
                        places,
                    },
                );
            }
            (_, NoticeKey::Bundle(key)) => sync.returned(
                session,
                SyncPlace::Bundle(
                    NoticePlace::new(place, self.sync_door()),
                    Handed::NotTaken,
                    key,
                ),
            ),
            (Command::NewTransactions, NoticeKey::Plain) => relay.returned(
                session,
                RelayPlace::Fluff(NoticePlace::new(place, self.relay_door()), Handed::NotTaken),
            ),
            (Command::NewCompactBlock, NoticeKey::Plain) => sync.returned(
                session,
                SyncPlace::CompactBlock(
                    NoticePlace::new(place, self.sync_door()),
                    Handed::NotTaken,
                ),
            ),
            // A 2015 is handed over with its key, and no other notice
            // has an owner's place.
            _ => {}
        }
    }

    /// A place that came back from the scheduler, to its owner.
    fn deliver(&mut self, back: Back) {
        match back {
            Back::Notice { command, place } => {
                let State::Established(session) = &self.state else {
                    return;
                };
                let (sync, relay) = (&self.owners.sync, &self.owners.relay);
                match command {
                    Command::NewTransactions => relay.returned(
                        session,
                        RelayPlace::Fluff(NoticePlace::new(place, self.relay_door()), Handed::Sent),
                    ),
                    Command::NewCompactBlock => sync.returned(
                        session,
                        SyncPlace::CompactBlock(
                            NoticePlace::new(place, self.sync_door()),
                            Handed::Sent,
                        ),
                    ),
                    // A stem and a 2015 come back with their keys, and
                    // nothing else this node starts is a notice.
                    _ => {}
                }
            }
            Back::Bundle { key, place } => {
                if let State::Established(session) = &self.state {
                    self.owners.sync.returned(
                        session,
                        SyncPlace::Bundle(
                            NoticePlace::new(place, self.sync_door()),
                            Handed::Sent,
                            key,
                        ),
                    );
                }
            }
            Back::Stem {
                key,
                at,
                first,
                second,
            } => self.verdict(
                key,
                StemVerdict::Finished { at: link::tick(at) },
                first,
                second,
            ),
        }
    }

    /// A stem's verdict to the relay, with its places.
    fn verdict(&mut self, key: StemKey, verdict: StemVerdict, first: Place, second: Option<Place>) {
        let State::Established(session) = &self.state else {
            return;
        };
        let places = std::iter::once(first)
            .chain(second)
            .map(|place| NoticePlace::new(place, self.relay_door()))
            .collect();
        self.owners.relay.returned(
            session,
            RelayPlace::Stem {
                key,
                verdict,
                places,
            },
        );
    }

    /// Whose form a close judges now.
    const fn phase(&self) -> Phase {
        match self.state {
            State::Handshaking(ref role) => role.phase(),
            State::Established(_) | State::Closing => Phase::Accepted,
        }
    }

    /// The end a message the session's form does not admit carries
    /// ([`route::form_end`]).
    fn form_end(&self) -> DialEnd {
        route::form_end(self.phase(), self.connector)
    }

    /// The end the link layer's refusal carries ([`route::refused_end`]).
    fn refused_end(&self, refused: Refused) -> DialEnd {
        route::refused_end(self.phase(), self.connector, refused)
    }

    /// Record `end` through the layer and leave. The layer closes the
    /// socket; the next turn of the loop returns. A dial still waiting on
    /// its handshake learns the end the row kept, which is `end` unless an
    /// earlier close got there first.
    fn close(&mut self, end: DialEnd) {
        self.shared.close(self.id, end);
        if let State::Handshaking(Role::Outbound { reply, .. }) =
            std::mem::replace(&mut self.state, State::Closing)
        {
            let kept = self.shared.ended(self.id).unwrap_or(end);
            answer(reply.send(Err(kept)));
        }
    }

    /// Close with `end` and answer a dial whose role was already taken out
    /// of the state. The dialer hears the end the row kept: the first end
    /// recorded wins, so a ban or a stop that closed first is what it hears.
    fn close_answering(
        &mut self,
        reply: oneshot::Sender<Result<DialOutcome, DialEnd>>,
        end: DialEnd,
    ) {
        self.close(end);
        let kept = self.shared.ended(self.id).unwrap_or(end);
        answer(reply.send(Err(kept)));
    }

    /// Serve the deadlines due now. The link's deadlines do not run while
    /// an owner holds the session's lease, so a reply that waits unread
    /// behind it is never late on this node's account.
    fn on_wake(&mut self) {
        let now = self.deadlines.now();
        for due in self.deadlines.due(now) {
            match due {
                Due::Handshake => {
                    tracing::debug!(id = ?self.id, "inbound handshake did not arrive in time");
                    self.close(DialEnd::levin_handshake_timeout());
                    return;
                }
                Due::Link => {
                    if let Err(close) = self.link.receiver.expire(link::at(now)) {
                        tracing::debug!(id = ?self.id, %close, "a link deadline passed");
                        self.close(self.refused_end(Refused::Link(close)));
                        return;
                    }
                }
                Due::Send => {
                    if let Err(late) = self.link.expire_sends(link::at(now)) {
                        tracing::debug!(id = ?self.id, %late, "a send deadline passed");
                        self.close(handshake::send_stalled());
                        return;
                    }
                }
                Due::TimedSync => self.send_timed_sync(),
            }
        }
    }

    /// Send this session's own 1002. Never while one is unanswered: its
    /// one place is out until the reply, and the next draw waits for it.
    fn send_timed_sync(&mut self) {
        let tip = self.shared.tip.borrow().clone();
        let Some(payload) = handshake::timed_sync_request_payload(tip.sync) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if self.ask(Own::TimedSync, &payload) {
            self.advertised.timed_sync_sent(tip.caps);
        }
    }

    /// Draw the next timed sync for this session.
    fn draw_timed_sync(&mut self) {
        let span = {
            let mut rng = self.shared.rng.lock().expect("session rng");
            self.shared.config.intervals.draw_timed_sync(&mut **rng)
        };
        let now = self.deadlines.now();
        self.deadlines.set_timed_sync(after(now, span));
    }

    /// The lease on a delivered message an owner is about to hold: the
    /// link's deadlines stop here, and the session reads nothing more
    /// until the lease's end comes back through the inbox.
    fn lease(&mut self, command: Command, charge: Charge) -> Taken {
        let since = self.link_now();
        self.link.receiver.pause(since);
        self.lease = Some(Lease { command, since });
        let door: Arc<dyn Door> = Arc::clone(&self.door) as Arc<dyn Door>;
        Taken::lease(charge, door)
    }

    /// One whole message, by state, command, and whether it answers a
    /// request this node sent.
    fn dispatch(&mut self, read: Read<Ask<A>>) {
        match read {
            Read::More => {}
            Read::Message(message, charge, owed) => self.delivered(message, charge, owed),
            Read::Answer {
                message,
                charge,
                key,
                place,
            } => self.answered(message, charge, key, place),
        }
    }

    /// A message the peer started.
    fn delivered(&mut self, message: Message, charge: Charge, owed: Option<Owed>) {
        let Some(command) = Command::from_wire(u32::from(message.command.get())) else {
            // The link layer admits only the table's commands; a receiver
            // that let another through is a defect, and the session is
            // refused all the same.
            self.close(self.form_end());
            return;
        };
        match std::mem::replace(&mut self.state, State::Closing) {
            State::Handshaking(Role::Inbound) => {
                self.state = State::Handshaking(Role::Inbound);
                if !route::opens(Phase::Accepted, command, false) {
                    tracing::debug!(id = ?self.id, ?command, "a message before the handshake; refused");
                    self.close(handshake::form_failure());
                    return;
                }
                // The request was delivered with its reply's place.
                let Some(owed) = owed else {
                    self.close(handshake::form_failure());
                    return;
                };
                self.inbound_request(owed, &message.payload, charge);
            }
            State::Handshaking(role @ Role::Outbound { .. }) => {
                // The dialed peer started something of its own before it
                // answered: its refusal, judged.
                tracing::debug!(id = ?self.id, ?command, "a message before the handshake; refused");
                if let Role::Outbound { reply, .. } = role {
                    self.close_answering(reply, handshake::handshake_refused(self.connector));
                }
            }
            State::Established(session) => {
                self.state = State::Established(session.clone());
                self.established(&session, command, message, charge, owed);
            }
            State::Closing => {}
        }
    }

    /// A reply to a request this node sent, with its key and place.
    fn answered(&mut self, message: Message, charge: Charge, key: Ask<A>, place: Place) {
        let Some(command) = Command::from_wire(u32::from(message.command.get())) else {
            self.close(self.form_end());
            return;
        };
        match (std::mem::replace(&mut self.state, State::Closing), key) {
            (
                State::Handshaking(Role::Outbound {
                    nonce, aim, reply, ..
                }),
                Ask::Own(Own::Handshake),
            ) => {
                // The handshake's place ends here: one is sent a session.
                let _spent = place;
                self.outbound_response(nonce, aim, reply, &message.payload, charge);
            }
            (State::Established(session), key) => {
                self.state = State::Established(session.clone());
                match key {
                    Ask::Own(Own::TimedSync) => {
                        self.places
                            .entry(Command::TimedSync)
                            .or_default()
                            .push(place);
                        self.timed_sync_response(&session, &message.payload, charge);
                    }
                    Ask::Own(Own::Handshake) => self.close(handshake::form_failure()),
                    Ask::Sync(key) => {
                        self.sync_answer(&session, command, message, charge, key, place)
                    }
                    Ask::Relay(key) => {
                        let Ok(batch) = route::decode_refill(&message.payload) else {
                            self.close(handshake::form_failure());
                            return;
                        };
                        let place = RequestPlace::new(place, self.relay_door());
                        let taken = self.lease(command, charge);
                        self.owners
                            .relay
                            .txpool_refill(&session, key, place, batch, taken);
                    }
                }
            }
            (State::Handshaking(role), _) => {
                // No request but the handshake's is sent before it is
                // done, so no other reply can be awaited.
                self.state = State::Handshaking(role);
                self.close(self.form_end());
            }
            (State::Closing, _) => {}
        }
    }

    /// A reply to one of chain sync's requests.
    fn sync_answer(
        &mut self,
        session: &Established,
        command: Command,
        message: Message,
        charge: Charge,
        key: A::Sync,
        place: Place,
    ) {
        let door: Arc<dyn KeyDoor<A::Sync>> = self.sync_door();
        let payload = message.payload;
        let inbound = match command {
            Command::NewCompactBlock => SyncInbound::MissingTxs(Answered {
                key,
                place: RequestPlace::new(place, door),
                payload,
            }),
            Command::ResponseHeaders => SyncInbound::ResponseHeaders(Answered {
                key,
                place: RequestPlace::new(place, door),
                payload,
            }),
            Command::ResponseBodies => SyncInbound::ResponseBodies(Answered {
                key,
                place: RequestPlace::new(place, door),
                payload,
            }),
            Command::ResponseBundleBodies => SyncInbound::ResponseBundleBodies(Answered {
                key,
                place: RequestPlace::new(place, door),
                payload,
            }),
            _ => {
                // The link layer holds a reply to its request's answer.
                tracing::error!(id = ?self.id, ?command, "a reply chain sync did not ask for; refused");
                self.close(handshake::form_failure());
                return;
            }
        };
        let taken = self.lease(command, charge);
        self.owners.sync.message(session, inbound, taken);
    }

    fn inbound_request(&mut self, owed: Owed, payload: &[u8], charge: Charge) {
        let network_id = self.shared.config.network_id;
        let (checked, nonce) = match handshake::check_request(payload, network_id, self.connector) {
            Ok(ok) => ok,
            Err(end) => {
                self.close(end);
                return;
            }
        };
        match self.shared.nonces.take(self.connector, &nonce) {
            NonceTake::NotOurs => {}
            NonceTake::SelfConnection => {
                tracing::debug!(id = ?self.id, "this node's own dial arrived; dropped");
                self.close(DialEnd::local_close_after_channel());
                return;
            }
            NonceTake::Probe { minted_at } => {
                // The sleep total, then the tick. A sleep between the two
                // reads is not in the total, so the age counted later
                // includes it. The tick first would leave that sleep out.
                let (arrived_at, asleep) = self.deadlines.owner().clock().asleep_then_now();
                if let Some(probes) = &self.shared.sinks.probes {
                    probes.probe_arrived(ProbeArrival {
                        minted_at,
                        arrived_at,
                        asleep,
                    });
                }
                self.close(DialEnd::local_close_after_channel());
                return;
            }
            NonceTake::MisroutedProbe => {
                tracing::error!(
                    id = ?self.id,
                    connector = ?self.connector,
                    "a probe of this node's onion arrived on a connector that is not Tor's; dropped, not evidence"
                );
                self.close(handshake::form_failure());
                return;
            }
        }
        // The reply goes ahead of anything an owner may send.
        let tip = self.shared.tip.borrow().clone();
        let disclosure = self.shared.sinks.peers.disclosure(self.connector);
        let Some(response) = handshake::response_payload(network_id, tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if !self.answer_own(owed, Command::Handshake, under::HANDSHAKE, &response) {
            return;
        }
        self.advertised.advertise(tip.caps);
        self.deadlines.clear_handshake();
        let Some(session) = self.establish() else {
            return;
        };
        let taken = self.lease(Command::Handshake, charge);
        self.owners
            .sync
            .claim(&session, checked.sync, ClaimCarrier::Handshake, taken);
    }

    fn outbound_response(
        &mut self,
        nonce: InFlightNonce,
        aim: DialAim,
        reply: oneshot::Sender<Result<DialOutcome, DialEnd>>,
        payload: &[u8],
        charge: Charge,
    ) {
        // The reply arrived: the nonce leaves the set.
        drop(nonce);
        let network_id = self.shared.config.network_id;
        let (checked, list) = match handshake::check_response(payload, network_id, self.connector) {
            Ok(ok) => ok,
            Err(end) => {
                self.close_answering(reply, end);
                return;
            }
        };
        match aim {
            DialAim::Confirm => {
                let end = DialEnd::local_close_after_channel();
                self.close(end);
                answer(reply.send(Ok(DialOutcome::Confirmed {
                    id: self.id,
                    node_data: checked.node_data,
                    list,
                    sync: checked.sync,
                })));
            }
            DialAim::Keep => {
                let Some(session) = self.establish() else {
                    answer(
                        reply.send(Err(self
                            .shared
                            .ended(self.id)
                            .unwrap_or_else(DialEnd::local_close_after_channel))),
                    );
                    return;
                };
                let taken = self.lease(Command::Handshake, charge);
                self.owners.sync.claim(
                    &session,
                    checked.sync.clone(),
                    ClaimCarrier::Handshake,
                    taken,
                );
                answer(reply.send(Ok(DialOutcome::Kept {
                    session,
                    node_data: checked.node_data,
                    list,
                    sync: checked.sync,
                })));
            }
        }
    }

    /// The handshake completed: the link admits every command, the gap
    /// fires, the row is marked, the owners are told and given their
    /// places, the first timed sync is drawn.
    fn establish(&mut self) -> Option<Established> {
        let session = self.shared.establish(self.id)?;
        let caps = self.tip_caps();
        self.link.set_caps(caps);
        self.link.receiver.establish();
        if let Some(gap) = self.gap.take() {
            // A connector that no longer waits is one that closed the
            // channel; the row's end says so.
            answer(gap.send(()));
        }
        self.state = State::Established(session.clone());
        self.shared.sinks.established(&session);
        let (sync, relay) = self.hand_out_places();
        self.owners.sync.on_established(&session, sync);
        self.owners.relay.on_established(&session, relay);
        self.draw_timed_sync();
        Some(session)
    }

    /// Every owner's places on this session, out of the session's hands.
    fn hand_out_places(&mut self) -> (SyncPlaces<A::Sync>, RelayPlaces<A::Relay>) {
        let mut take = |command: Command| self.places.remove(&command).unwrap_or_default();
        let (compact, bundle, missing, headers, bodies, bundle_bodies, fluff, stems, complement) = (
            take(Command::NewCompactBlock),
            take(Command::NewBundle),
            take(Command::RequestCompactMissingTx),
            take(Command::RequestHeaders),
            take(Command::RequestBodies),
            take(Command::RequestBundleBodies),
            take(Command::NewTransactions),
            take(Command::StemTransaction),
            take(Command::GetTxpoolComplement),
        );
        let sync_door: Arc<SyncDoor<A>> = self.sync_door();
        let relay_door: Arc<RelayDoor<A>> = self.relay_door();
        let sync_plain: Arc<dyn Door> = Arc::clone(&sync_door) as Arc<dyn Door>;
        let relay_plain: Arc<dyn Door> = Arc::clone(&relay_door) as Arc<dyn Door>;
        let sync_keyed: Arc<dyn KeyDoor<A::Sync>> = sync_door;
        let relay_keyed: Arc<dyn KeyDoor<A::Relay>> = relay_door;
        let sync = SyncPlaces {
            compact_blocks: notices(compact, &sync_plain),
            bundles: notices(bundle, &sync_plain),
            missing_txs: requests(missing, &sync_keyed),
            headers: requests(headers, &sync_keyed),
            bodies: requests(bodies, &sync_keyed),
            bundle_bodies: requests(bundle_bodies, &sync_keyed),
        };
        let relay = RelayPlaces {
            fluff: notices(fluff, &relay_plain),
            stems: notices(stems, &relay_plain),
            complement: requests(complement, &relay_keyed),
            window: WindowToken::new(relay_plain),
        };
        (sync, relay)
    }

    /// `Established`: the dispatch table ([`route::route`]), then the
    /// owner the message is for, with its lease.
    fn established(
        &mut self,
        session: &Established,
        command: Command,
        message: Message,
        charge: Charge,
        owed: Option<Owed>,
    ) {
        let reply = message.reply;
        let door: Arc<dyn Door> = Arc::clone(&self.door) as Arc<dyn Door>;
        let route = match route::route(command, message, owed, &door) {
            Ok(route) => route,
            Err(unrouted) => {
                if unrouted == Unrouted::OffTable {
                    tracing::error!(id = ?self.id, ?command, reply, "the link layer admitted a message the table does not; refused");
                }
                return self.close(handshake::form_failure());
            }
        };
        match route {
            Route::TimedSyncRequest(owed, payload) => {
                self.timed_sync_request(session, owed, &payload, charge);
            }
            Route::Fluff(batch) => {
                let taken = self.lease(command, charge);
                self.owners.relay.new_transactions(session, batch, taken);
            }
            Route::Stem(stem) => {
                let taken = self.lease(command, charge);
                self.owners.relay.stem_transaction(session, stem, taken);
            }
            Route::Complement(pool, asked) => {
                let taken = self.lease(command, charge);
                self.owners
                    .relay
                    .txpool_complement(session, pool, asked, taken);
            }
            Route::Sync(sync) => {
                let taken = self.lease(command, charge);
                self.owners.sync.message(session, sync, taken);
            }
        }
    }

    /// A peer's 1002: its claim to the sync owner, our tip and disclosure
    /// back.
    ///
    /// No rate bound on a peer's 1002s (Rick, 2026-11-05), because none is
    /// needed:
    /// - Repeat requests cannot scrape the lists. The disclosure is the
    ///   connector's cached sample (D3), drawn once per window and served
    ///   unchanged to every request in it.
    /// - Each answer is about the size of its request: our tip and at most
    ///   `DISCLOSE_COUNT` addresses.
    /// - Per-session backpressure bounds our work. The claim carries this
    ///   message's lease, so the session reads the peer's next cell only
    ///   once the sync owner has taken the claim (§7.7); a peer that sends
    ///   1002s faster waits on its own session.
    ///
    /// `--p2p-disclose-early` draws afresh on every request while it runs.
    /// That is the operator's local choice for a node bootstrapping its own
    /// lists, not a peer's lever.
    fn timed_sync_request(
        &mut self,
        session: &Established,
        owed: Owed,
        payload: &[u8],
        charge: Charge,
    ) {
        let Ok(request) = TimedSyncRequest::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        let tip = self.shared.tip.borrow().clone();
        let disclosure = self.shared.sinks.peers.disclosure(self.connector);
        let Some(response) = handshake::timed_sync_response_payload(tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if !self.answer_own(owed, Command::TimedSync, under::TIMED_SYNC, &response) {
            return;
        }
        // The peer reads this tip from here, but what it sent before
        // reading it may still be on the wire: the tip joins the floor.
        self.advertised.advertise(tip.caps);
        let taken = self.lease(Command::TimedSync, charge);
        self.owners.sync.claim(
            session,
            request.payload_data,
            ClaimCarrier::TimedSync,
            taken,
        );
    }

    /// The reply to this session's own 1002. The link layer delivers it
    /// with the key the request was registered with, so it is the one
    /// awaited (PWD-B1).
    fn timed_sync_response(&mut self, session: &Established, payload: &[u8], charge: Charge) {
        let Ok(response) = TimedSyncResponse::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        // The peer answered after reading everything sent before our 1002:
        // the tips advertised before it are released.
        self.advertised.timed_sync_answered();
        let TimedSyncResponse {
            payload_data,
            local_peerlist_new,
        } = response;
        let sync: CoreSyncData = payload_data;
        let taken = self.lease(Command::TimedSync, charge);
        self.owners
            .sync
            .claim(session, sync, ClaimCarrier::TimedSync, taken);
        self.shared
            .sinks
            .peers
            .list_received(session, local_peerlist_new);
        self.draw_timed_sync();
    }
}

/// `places`, as notice places of `C` on the session `door` reaches.
fn notices<C: NoticeKind>(places: Vec<Place>, door: &Arc<dyn Door>) -> Vec<NoticePlace<C>> {
    places
        .into_iter()
        .map(|place| NoticePlace::new(place, Arc::clone(door)))
        .collect()
}

/// `places`, as request places of `C` on the session `door` reaches.
fn requests<C: RequestKind, K>(
    places: Vec<Place>,
    door: &Arc<dyn KeyDoor<K>>,
) -> Vec<RequestPlace<C, K>> {
    places
        .into_iter()
        .map(|place| RequestPlace::new(place, Arc::clone(door)))
        .collect()
}

/// A reply to a waiter that may have gone: the dial's task was dropped at
/// stop, or the connector stopped waiting on the gap. Nothing to do.
fn answer<T>(sent: Result<(), T>) {
    if let Err(_gone) = sent {}
}
