// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's task (brief §7.1–§7.7).
//!
//! The task owns the receive half, the bytes it has not parsed, the
//! session's timing-engine owner and the one-permit semaphore. It is the
//! one writer of the session's state: `Handshaking` until the handshake
//! completes in the direction the connection was made, `Established` until
//! an end is recorded, then gone.
//!
//! It reads cells through the session's link (`shekyl_link::Receiver`),
//! which admits a message under its command's cap, holds a reply to the
//! request it answers, and closes the session when a message or a reply is
//! late (`LINK_LAYER_LAYOUT.md` §5). Every whole message goes through one
//! `match` over its command and whether it is a reply; what the link layer
//! admitted and the state does not accept is a form failure and closes the
//! session.
//!
//! The permit (`SESSION_QUEUE_DEPTH` = 1) is taken before a cell is
//! parsed. A message the layer handles itself returns it at once; a
//! message an owner handles travels with it as the owner's [`Taken`], the
//! lease, and the next cell is parsed when the owner drops it. While the
//! lease is held the link's deadlines do not run: the wait is this
//! node's.

use std::sync::Arc;

use shekyl_capped_stream::Session;
use shekyl_levin::{
    Command, CoreSyncData, GetTxpoolComplement, NewTransactions, PortableMap,
    ResponseTxpoolComplement, StemTransaction, TimedSyncRequest, TimedSyncResponse, TipCaps,
};
use shekyl_link::{whole, Charge, Close, Entitlement, Message, MessageId};
use shekyl_timing_engine::{Clock, OwnerClass};
use shekyl_transport_layer::{ConnectorId, DialEnd, SocketId, StreamEnd};
use tokio::sync::{oneshot, Notify, OwnedSemaphorePermit, Semaphore};

use crate::handle::{Asked, Control, Established, RequestId, SendRefused};
use crate::handshake;
use crate::layer::{DialAim, DialOutcome, Shared, SESSION_QUEUE_DEPTH};
use crate::link::{self, Link, Read, Refused, Unread};
use crate::nonce::{InFlightNonce, NonceTake};
use crate::owners::{ClaimCarrier, ProbeArrival, SyncInbound, Taken};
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

/// The session task. Runs until an end is recorded or observed; then the
/// row is taken out and the owners told.
pub(crate) async fn run<C: Clock + Clone + Send + Sync + 'static>(
    shared: Arc<Shared<C>>,
    id: SocketId,
    connector: ConnectorId,
    session: Session,
    gap: Option<oneshot::Sender<()>>,
    stop: Arc<Notify>,
    role: Role,
) {
    let (fallback, left) = {
        let mut task = match Task::start(&shared, id, connector, session, gap, role) {
            Ok(task) => task,
            Err(role) => {
                // No timing-engine owner: the daemon is stopping.
                let end = DialEnd::local_close_after_channel();
                shared.close(id, end);
                let (_, end) = shared.finish(id, end);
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
    let (facts, end) = shared.finish(id, fallback);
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

struct Task<'a, C: Clock + Clone> {
    shared: &'a Arc<Shared<C>>,
    id: SocketId,
    session: Session,
    /// The session's link: the receive side and this node's message ids,
    /// shared with the session's handle once it is established.
    link: Arc<Link>,
    /// The tips this session advertised that the peer's relay gate may
    /// still decide by (§18.5): the link never admits under less than
    /// their caps.
    advertised: Advertised,
    deadlines: Deadlines<C>,
    permits: Arc<Semaphore>,
    gap: Option<oneshot::Sender<()>>,
    state: State,
    connector: ConnectorId,
    /// Bytes the transport delivered that are not parsed yet: the rest of
    /// a frame after the message an owner holds, or the start of a cell.
    unread: Unread,
    /// This session's own 1002 while its reply is awaited.
    sync_asked: Option<MessageId>,
}

impl<'a, C: Clock + Clone + Send + Sync + 'static> Task<'a, C> {
    fn start(
        shared: &'a Arc<Shared<C>>,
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
        let link = Arc::new(Link::new(caps, link::at(deadlines.now())));
        Ok(Self {
            shared,
            id,
            session,
            link,
            advertised,
            deadlines,
            permits: Arc::new(Semaphore::new(SESSION_QUEUE_DEPTH)),
            gap,
            state: State::Handshaking(role),
            connector,
            unread: Unread::default(),
            sync_asked: None,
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
    fn link_now(&self) -> std::time::Duration {
        link::at(self.deadlines.now())
    }

    /// Arm the wake for the link's first deadline as it stands.
    fn arm_link(&mut self) {
        let next = self.link.lock().receiver.next_deadline();
        self.deadlines.set_link(next.map(link::tick));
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
                // The reply's deadline is the link layer's, from here.
                if let Err(refused) = self.ask(Command::Handshake, &request) {
                    self.unsent(&refused);
                }
            }
            State::Established(_) | State::Closing => {}
        }
        self.read_loop(stop).await
    }

    /// Send one of the session layer's own requests, 1001 or 1002: its
    /// reply's entitlement is registered before its bytes are queued, and
    /// withdrawn if the queue refuses them. The reply is held to the
    /// command's own cap.
    fn ask(&mut self, command: Command, payload: &[u8]) -> Result<MessageId, SendRefused> {
        let now = self.link_now();
        let id = {
            let mut link = self.link.lock();
            let entitled = link
                .cap_in_force(command)
                .expect("the session layer's two commands have fixed caps");
            let Some(id) = link.mint() else {
                drop(link);
                self.close(DialEnd::local_close_after_channel());
                return Err(SendRefused::Closed);
            };
            let entitlement = Entitlement {
                request: command.link(),
                entitled,
            };
            if let Err(refused) = link.receiver.request_sent(id, entitlement, now) {
                tracing::debug!(id = ?self.id, ?command, %refused, "a session request was not registered");
                return Err(SendRefused::Closed);
            }
            let cells = whole(id, false, command.link(), payload)
                .expect("a payload within a fixed cap is within what a message declares");
            if let Err(refused) = self.shared.send_bytes(self.id, cells) {
                link.receiver.withdraw(id);
                return Err(refused);
            }
            id
        };
        self.arm_link();
        Ok(id)
    }

    /// Answer the peer's request `asked` with `payload`, whole.
    fn answer_request(
        &self,
        asked: &Asked,
        command: Command,
        payload: &[u8],
    ) -> Result<(), SendRefused> {
        let cells = whole(asked.id(), true, command.link(), payload)
            .expect("a payload within a fixed cap is within what a message declares");
        self.shared.send_bytes(self.id, cells)
    }

    async fn read_loop(&mut self, stop: &Notify) -> Stop {
        loop {
            if let State::Closing = self.state {
                return Stop::Told;
            }
            // The permit first: a message the owner still holds stalls
            // the parse, and the peer's bytes wait in the stream.
            let permit = tokio::select! {
                biased;
                () = stop.notified() => return Stop::Told,
                wake = self.deadlines.owner().wait_wake_async() => {
                    if wake.is_err() {
                        // The engine closed: the daemon is stopping.
                        return Stop::Told;
                    }
                    self.on_wake();
                    continue;
                }
                () = self.link.rearm.notified() => {
                    self.arm_link();
                    continue;
                }
                permit = Arc::clone(&self.permits).acquire_owned() => {
                    permit.expect("the session's semaphore is never closed")
                }
            };
            let (message, charge) = loop {
                // Before every parse, not only when bytes arrive: one
                // delivery can carry several messages, and the tip can
                // move while an owner holds the first, so the next opening
                // cell, already here, is still judged at the caps in force
                // when it is parsed.
                let caps = self.tip_caps();
                let now = self.link_now();
                let read = {
                    let mut link = self.link.lock();
                    link.set_caps(caps);
                    link::read(&mut link, now, &mut self.unread)
                };
                self.arm_link();
                match read {
                    Ok(Read::Message(message, charge)) => break (message, charge),
                    Ok(Read::More) => {}
                    Err(refused) => {
                        tracing::debug!(id = ?self.id, ?refused, "the link layer closes the session");
                        self.close(self.refused_end(refused));
                        return Stop::Told;
                    }
                }
                tokio::select! {
                    biased;
                    () = stop.notified() => return Stop::Told,
                    wake = self.deadlines.owner().wait_wake_async() => {
                        if wake.is_err() {
                            return Stop::Told;
                        }
                        self.on_wake();
                        if let State::Closing = self.state {
                            return Stop::Told;
                        }
                    }
                    () = self.link.rearm.notified() => self.arm_link(),
                    frame = self.session.recv() => {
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
            };
            self.dispatch(message, charge, permit);
        }
    }

    /// The end a message the session's form does not admit carries: while
    /// this node's own dial waits for its handshake reply, the dialed
    /// peer's refusal (`handshake::handshake_refused`, judged against the
    /// address); on an inbound handshake or an established session, a form
    /// failure (`handshake::form_failure`, local).
    fn form_end(&self) -> DialEnd {
        match self.state {
            State::Handshaking(Role::Outbound { .. }) => {
                handshake::handshake_refused(self.connector)
            }
            State::Handshaking(Role::Inbound) | State::Established(_) | State::Closing => {
                handshake::form_failure()
            }
        }
    }

    /// The end the link layer's refusal carries.
    ///
    /// First bytes that are not a cell, on a connection this node
    /// accepted, are another framing and judge nobody: every node before
    /// the cell layer opens that way. In answer to this node's own dial
    /// they are the dialed peer's refusal like any other: a node on the
    /// old framing sends nothing there, it closes. A reply that did not
    /// come in time is the late reply's end. Every other close is the
    /// peer breaking the session's form ([`Self::form_end`]).
    fn refused_end(&self, refused: Refused) -> DialEnd {
        match refused {
            Refused::NotThisWire => match self.state {
                State::Handshaking(Role::Outbound { .. }) => {
                    handshake::handshake_refused(self.connector)
                }
                State::Handshaking(Role::Inbound) | State::Established(_) | State::Closing => {
                    handshake::framing_mismatch()
                }
            },
            Refused::Link(Close::ReplyLate { .. }) => handshake::reply_late(),
            Refused::Link(_) => self.form_end(),
        }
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

    /// A send this task made did not queue. A full queue is the layer's
    /// close, with the stamped end recorded, so the task stops. A closed
    /// queue is the connector sealing the stream: it stored its end on the
    /// inbound side, which the reader is about to deliver, so the task
    /// keeps reading rather than ending on this node's close. A close of
    /// this node's own has recorded its end and rung the stop already.
    fn unsent(&mut self, refused: &SendRefused) {
        tracing::debug!(id = ?self.id, %refused, "a message was not queued");
        if matches!(refused, SendRefused::QueueFull) {
            self.state = State::Closing;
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
                    let expired = self.link.lock().receiver.expire(link::at(now));
                    if let Err(close) = expired {
                        tracing::debug!(id = ?self.id, %close, "a link deadline passed");
                        self.close(self.refused_end(Refused::Link(close)));
                        return;
                    }
                }
                Due::TimedSync => self.send_timed_sync(),
            }
        }
        self.arm_link();
    }

    /// Send this session's own 1002. Never while one is unanswered: the
    /// command table gives 1002 room for one, and the next draw waits for
    /// the reply.
    fn send_timed_sync(&mut self) {
        if self.sync_asked.is_some() {
            return;
        }
        let tip = self.shared.tip.borrow().clone();
        let Some(payload) = handshake::timed_sync_request_payload(tip.sync) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        match self.ask(Command::TimedSync, &payload) {
            Ok(id) => {
                self.sync_asked = Some(id);
                self.advertised.timed_sync_sent(tip.caps);
            }
            Err(refused) => self.unsent(&refused),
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
    /// link's deadlines stop here and run again when it drops.
    fn lease(&self, command: Command, charge: Charge, permit: OwnedSemaphorePermit) -> Taken {
        let since = self.link_now();
        self.link.lock().receiver.pause(since);
        let control: Arc<dyn Control> = Arc::clone(self.shared) as Arc<dyn Control>;
        Taken::lease(
            permit,
            charge,
            Arc::clone(&self.link),
            control,
            command,
            since,
        )
    }

    /// One whole message, by state, command and whether it is a reply.
    /// The permit and the charge go with the message to an owner as its
    /// lease, or are dropped here.
    fn dispatch(&mut self, message: Message, charge: Charge, permit: OwnedSemaphorePermit) {
        let Some(command) = Command::from_wire(u32::from(message.command.get())) else {
            // The link layer admits only the table's commands; a receiver
            // that let another through is a defect, and the session is
            // refused all the same.
            self.close(self.form_end());
            return;
        };
        match std::mem::replace(&mut self.state, State::Closing) {
            State::Handshaking(role) => self.handshaking(role, command, &message, charge, permit),
            State::Established(session) => {
                self.state = State::Established(session.clone());
                self.established(&session, command, message, charge, permit);
            }
            State::Closing => {}
        }
    }

    /// `Handshaking`: the only message accepted is the 1001 of this
    /// session's direction.
    fn handshaking(
        &mut self,
        role: Role,
        command: Command,
        message: &Message,
        charge: Charge,
        permit: OwnedSemaphorePermit,
    ) {
        match (role, command, message.reply) {
            (Role::Inbound, Command::Handshake, false) => {
                let asked = Asked::new(message.id, Command::Handshake);
                self.inbound_request(&asked, &message.payload, charge, permit);
            }
            (
                Role::Outbound {
                    nonce,
                    aim,
                    reply,
                    request: _,
                    advertised: _,
                },
                Command::Handshake,
                true,
            ) => self.outbound_response(nonce, aim, reply, &message.payload, charge, permit),
            (role, _, _) => {
                tracing::debug!(id = ?self.id, ?command, "a message before the handshake; refused");
                if let Role::Outbound { reply, .. } = role {
                    // The dialed peer answered with something else: its
                    // refusal, judged.
                    self.close_answering(reply, handshake::handshake_refused(self.connector));
                } else {
                    self.close(handshake::form_failure());
                }
            }
        }
    }

    fn inbound_request(
        &mut self,
        asked: &Asked,
        payload: &[u8],
        charge: Charge,
        permit: OwnedSemaphorePermit,
    ) {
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
                if let Some(probes) = &self.shared.owners.probes {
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
        let disclosure = self.shared.owners.peers.disclosure(self.connector);
        let Some(response) = handshake::response_payload(network_id, tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if let Err(refused) = self.answer_request(asked, Command::Handshake, &response) {
            self.unsent(&refused);
            return;
        }
        self.advertised.advertise(tip.caps);
        self.deadlines.clear_handshake();
        let Some(session) = self.establish() else {
            return;
        };
        let taken = self.lease(Command::Handshake, charge, permit);
        self.shared
            .owners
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
        permit: OwnedSemaphorePermit,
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
                let taken = self.lease(Command::Handshake, charge, permit);
                self.shared.owners.sync.claim(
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
    /// fires, the row is marked, the owners are told, the first timed sync
    /// is drawn.
    fn establish(&mut self) -> Option<Established> {
        let session = self.shared.establish(self.id, Arc::clone(&self.link))?;
        {
            let mut link = self.link.lock();
            link.set_caps(self.tip_caps());
            link.receiver.establish();
        }
        if let Some(gap) = self.gap.take() {
            // A connector that no longer waits is one that closed the
            // channel; the row's end says so.
            answer(gap.send(()));
        }
        self.state = State::Established(session.clone());
        self.shared.owners.established(&session);
        self.draw_timed_sync();
        Some(session)
    }

    /// `Established`: the dispatch table (brief §7.2), by command and by
    /// whether the message is a reply. The link layer has already refused
    /// a command outside the table, a reply-only command a peer started, a
    /// second handshake, and a reply that names no request this node sent
    /// or is not that request's answer (`LINK_LAYER_LAYOUT.md` §5,
    /// transitions 4, 9 and 10). The last arm is what those leave: nothing
    /// a peer can reach, and a form failure if a defect lets one through.
    fn established(
        &mut self,
        session: &Established,
        command: Command,
        message: Message,
        charge: Charge,
        permit: OwnedSemaphorePermit,
    ) {
        let Message {
            id, reply, payload, ..
        } = message;
        let request = RequestId::of(id);
        let asked = || Asked::new(id, command);
        let sync = match (command, reply) {
            (Command::TimedSync, false) => {
                return self.timed_sync_request(session, &asked(), &payload, charge, permit);
            }
            (Command::TimedSync, true) => {
                return self.timed_sync_response(session, id, &payload, charge, permit);
            }
            (Command::NewTransactions, false) => {
                return match NewTransactions::load(&payload) {
                    Ok(batch) => {
                        let taken = self.lease(command, charge, permit);
                        self.shared
                            .owners
                            .relay
                            .new_transactions(session, batch, taken);
                    }
                    Err(_) => self.close(handshake::form_failure()),
                };
            }
            (Command::StemTransaction, false) => {
                return match StemTransaction::load(&payload) {
                    Ok(stem) => {
                        let taken = self.lease(command, charge, permit);
                        self.shared
                            .owners
                            .relay
                            .stem_transaction(session, stem, taken);
                    }
                    Err(_) => self.close(handshake::form_failure()),
                };
            }
            (Command::GetTxpoolComplement, false) => {
                return match GetTxpoolComplement::load(&payload) {
                    Ok(pool) => {
                        let taken = self.lease(command, charge, permit);
                        self.shared
                            .owners
                            .relay
                            .txpool_complement(session, pool, asked(), taken);
                    }
                    Err(_) => self.close(handshake::form_failure()),
                };
            }
            (Command::ResponseTxpoolComplement, true) => {
                return match ResponseTxpoolComplement::load(&payload) {
                    Ok(batch) => {
                        let taken = self.lease(command, charge, permit);
                        self.shared
                            .owners
                            .relay
                            .txpool_refill(session, request, batch, taken);
                    }
                    Err(_) => self.close(handshake::form_failure()),
                };
            }
            (Command::NewCompactBlock, false) => SyncInbound::NewCompactBlock(payload),
            (Command::NewCompactBlock, true) => SyncInbound::MissingTxs(request, payload),
            (Command::RequestCompactMissingTx, false) => {
                SyncInbound::RequestCompactMissingTx(asked(), payload)
            }
            (Command::RequestHeaders, false) => SyncInbound::RequestHeaders(asked(), payload),
            (Command::ResponseHeaders, true) => SyncInbound::ResponseHeaders(request, payload),
            (Command::RequestBodies, false) => SyncInbound::RequestBodies(asked(), payload),
            (Command::ResponseBodies, true) => SyncInbound::ResponseBodies(request, payload),
            (Command::NewBundle, false) => SyncInbound::NewBundle(payload),
            (Command::RequestBundleBodies, false) => {
                SyncInbound::RequestBundleBodies(asked(), payload)
            }
            (Command::ResponseBundleBodies, true) => {
                SyncInbound::ResponseBundleBodies(request, payload)
            }
            (
                Command::Handshake
                | Command::NewTransactions
                | Command::StemTransaction
                | Command::GetTxpoolComplement
                | Command::RequestCompactMissingTx
                | Command::RequestHeaders
                | Command::RequestBodies
                | Command::NewBundle
                | Command::RequestBundleBodies,
                true,
            )
            | (
                Command::Handshake
                | Command::ResponseTxpoolComplement
                | Command::ResponseHeaders
                | Command::ResponseBodies
                | Command::ResponseBundleBodies,
                false,
            ) => {
                tracing::error!(id = ?self.id, ?command, reply, "the link layer admitted a message the table does not; refused");
                return self.close(handshake::form_failure());
            }
        };
        let taken = self.lease(command, charge, permit);
        self.shared.owners.sync.message(session, sync, taken);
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
        asked: &Asked,
        payload: &[u8],
        charge: Charge,
        permit: OwnedSemaphorePermit,
    ) {
        let Ok(request) = TimedSyncRequest::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        let tip = self.shared.tip.borrow().clone();
        let disclosure = self.shared.owners.peers.disclosure(self.connector);
        let Some(response) = handshake::timed_sync_response_payload(tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if let Err(refused) = self.answer_request(asked, Command::TimedSync, &response) {
            self.unsent(&refused);
            return;
        }
        // The peer reads this tip from here, but what it sent before
        // reading it may still be on the wire: the tip joins the floor.
        self.advertised.advertise(tip.caps);
        let taken = self.lease(Command::TimedSync, charge, permit);
        self.shared.owners.sync.claim(
            session,
            request.payload_data,
            ClaimCarrier::TimedSync,
            taken,
        );
    }

    /// The reply to this session's own 1002. The link layer delivers one
    /// only for a request this session sent and has not had answered
    /// (PWD-B1), so it is the one awaited.
    fn timed_sync_response(
        &mut self,
        session: &Established,
        id: MessageId,
        payload: &[u8],
        charge: Charge,
        permit: OwnedSemaphorePermit,
    ) {
        if self.sync_asked.take() != Some(id) {
            tracing::error!(id = ?self.id, "the link layer delivered a timed-sync reply this session does not await; refused");
            self.close(handshake::form_failure());
            return;
        }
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
        let taken = self.lease(Command::TimedSync, charge, permit);
        self.shared
            .owners
            .sync
            .claim(session, sync, ClaimCarrier::TimedSync, taken);
        self.shared
            .owners
            .peers
            .list_received(session, local_peerlist_new);
        self.draw_timed_sync();
    }
}

/// A reply to a waiter that may have gone: the dial's task was dropped at
/// stop, or the connector stopped waiting on the gap. Nothing to do.
fn answer<T>(sent: Result<(), T>) {
    if let Err(_gone) = sent {}
}
