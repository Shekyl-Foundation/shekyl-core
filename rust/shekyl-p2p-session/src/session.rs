// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One session's task (brief §7.1–§7.7).
//!
//! The task owns the receive half, the bucket reader, the session's
//! timing-engine owner and the one-permit semaphore. It is the one writer
//! of the session's state: `Handshaking` until the handshake completes in
//! the direction the connection was made, `Established` until an end is
//! recorded, then gone. Every bucket it reads goes through one `match`
//! over [`Command`]; a bucket the state does not accept is a form failure
//! and closes the session.
//!
//! The permit (`SESSION_QUEUE_DEPTH` = 1) is taken before a bucket is
//! parsed. A bucket the layer handles itself returns it at once; a bucket
//! an owner handles travels with it as the owner's [`Taken`], and the
//! next frame is read when the owner drops it.

use std::sync::Arc;

use shekyl_capped_stream::Session;
use shekyl_levin::{
    BucketReader, Command, CoreSyncData, GetTxpoolComplement, NewTransactions, PortableMap,
    ReceiveCaps, Received, ResponseTxpoolComplement, TimedSyncRequest, TimedSyncResponse, TipCaps,
};
use shekyl_timing_engine::{Clock, OwnerClass};
use shekyl_transport_layer::{CloseCause, ConnectorId, DialEnd, SocketId, StreamEnd};
use tokio::sync::{oneshot, Notify, OwnedSemaphorePermit, Semaphore};

use crate::handle::{Established, SendRefused};
use crate::handshake;
use crate::layer::{DialAim, DialOutcome, Shared, SESSION_QUEUE_DEPTH};
use crate::nonce::{InFlightNonce, NonceTake};
use crate::owners::{ClaimCarrier, ProbeArrival, SyncInbound, Taken};
use crate::timing::{after, ticks, Deadlines, Due};

/// Which direction the connection was made, and what the outbound side
/// carries until its response arrives.
pub(crate) enum Role {
    Inbound,
    Outbound {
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
/// One own 1002 is outstanding at most (`send_timed_sync` waits for the
/// response), so the held tips fold into three caps and nothing a peer
/// sends grows the state.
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
        // Never reached while `send_timed_sync` waits for the response. A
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
    reader: BucketReader,
    /// The caps the reader applies once the session is established,
    /// shared with the session's handle.
    caps: Option<ReceiveCaps>,
    /// The tips this session advertised that the peer's relay gate may
    /// still decide by (§18.5): the reader never takes less than their caps.
    advertised: Advertised,
    deadlines: Deadlines<C>,
    permits: Arc<Semaphore>,
    gap: Option<oneshot::Sender<()>>,
    state: State,
    connector: ConnectorId,
    /// Bytes the transport delivered and the reader has not taken. A frame
    /// can be larger than the ceiling in force; the reader takes a prefix,
    /// the message is parsed, and the rest waits here.
    unread: Vec<u8>,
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
        Ok(Self {
            shared,
            id,
            session,
            reader: BucketReader::new(),
            caps: None,
            advertised,
            deadlines: Deadlines::new(owner),
            permits: Arc::new(Semaphore::new(SESSION_QUEUE_DEPTH)),
            gap,
            state: State::Handshaking(role),
            connector,
            unread: Vec::new(),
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

    /// Set the reader's tip caps to [`Self::tip_caps`] before it parses a
    /// header. Called before every parse, not only when bytes are fed: one
    /// delivery can carry several messages, and the tip can move while an
    /// owner holds the first, so the next header, already cached, must
    /// still be read at the caps in force when it is parsed.
    fn refresh_tip_caps(&self) {
        if let Some(caps) = &self.caps {
            caps.set_tip(self.tip_caps());
        }
    }

    /// Hand the reader as much of [`Self::unread`] as the ceiling allows.
    /// The bytes arrived after any claim a peer sent them against.
    fn feed_unread(&mut self) -> Result<(), shekyl_levin::Error> {
        self.reader.feed_pending(&mut self.unread)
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
                match self.shared.send_bytes(self.id, request) {
                    Ok(()) => {
                        let timeout = ticks(self.shared.config.intervals.invoke_timeout);
                        self.deadlines.set_invoke(after(now, timeout));
                    }
                    Err(refused) => self.unsent(&refused),
                }
            }
            State::Established(_) | State::Closing => {}
        }
        self.read_loop(stop).await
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
                    // No permit: an owner holds the last message, and the
                    // stream waits unread on this node.
                    let held = self.permits.available_permits() == 0;
                    self.on_wake(held);
                    continue;
                }
                permit = Arc::clone(&self.permits).acquire_owned() => {
                    permit.expect("the session's semaphore is never closed")
                }
            };
            let received = loop {
                self.refresh_tip_caps();
                match self.reader.next_message() {
                    Ok(Some(received)) => break received,
                    Ok(None) => {}
                    Err(error) => {
                        tracing::debug!(id = ?self.id, ?error, "levin framing error");
                        self.close(self.framing_end(&error));
                        return Stop::Told;
                    }
                }
                if self.unread.is_empty() {
                    tokio::select! {
                        biased;
                        () = stop.notified() => return Stop::Told,
                        wake = self.deadlines.owner().wait_wake_async() => {
                            if wake.is_err() {
                                return Stop::Told;
                            }
                            self.on_wake(false);
                            if let State::Closing = self.state {
                                return Stop::Told;
                            }
                            continue;
                        }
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
                            self.unread = frame;
                        }
                    }
                }
                if let Err(error) = self.feed_unread() {
                    tracing::debug!(id = ?self.id, ?error, "levin framing error");
                    self.close(self.framing_end(&error));
                    return Stop::Told;
                }
            };
            self.dispatch(received, permit);
        }
    }

    /// The end a bucket the session's form does not admit carries: while
    /// this node's own dial waits for its handshake response, the dialed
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

    /// The end a Levin framing error carries. What it is evidence of is
    /// [`Self::form_end`]'s for the session's state, whichever error it
    /// was; the D12 cause beside it is the error's own where it has one
    /// (`handshake::framing_kind`), and the form end's otherwise.
    fn framing_end(&self, error: &shekyl_levin::Error) -> DialEnd {
        let form = self.form_end();
        match handshake::framing_kind(error) {
            Some(kind) => DialEnd::new(form.failure(), CloseCause::new(kind)),
            None => form,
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
        tracing::debug!(id = ?self.id, %refused, "a bucket was not queued");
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

    /// Serve the deadlines due now. `held` is an owner holding the
    /// session's permit: the stream is unread on this node's account.
    fn on_wake(&mut self, held: bool) {
        let now = self.deadlines.now();
        for due in self.deadlines.due(now) {
            match due {
                Due::Invoke if held => {
                    // The response may be in the stream, unread because an
                    // owner of this node's holds the session. The stall is
                    // ours, not the peer's: its window starts again.
                    tracing::debug!(
                        id = ?self.id,
                        "the invoke deadline passed while an owner held the session; deferred"
                    );
                    let timeout = ticks(self.shared.config.intervals.invoke_timeout);
                    self.deadlines.set_invoke(after(now, timeout));
                }
                Due::Handshake => {
                    tracing::debug!(id = ?self.id, "inbound handshake did not arrive in time");
                    self.close(DialEnd::levin_handshake_timeout());
                    return;
                }
                Due::Invoke => {
                    tracing::debug!(id = ?self.id, "no response within the invoke deadline");
                    self.close(handshake::invoke_timeout());
                    return;
                }
                Due::TimedSync => self.send_timed_sync(),
            }
        }
    }

    /// Send this session's own 1002 and arm the invoke deadline. Never
    /// while an invoke is outstanding: the draw waits for the response.
    fn send_timed_sync(&mut self) {
        if self.deadlines.invoke_pending() {
            return;
        }
        let tip = self.shared.tip.borrow().clone();
        let Some(bucket) = handshake::timed_sync_request_bucket(tip.sync) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if let Err(refused) = self.shared.send_bytes(self.id, bucket) {
            self.unsent(&refused);
            return;
        }
        self.advertised.timed_sync_sent(tip.caps);
        let now = self.deadlines.now();
        let timeout = ticks(self.shared.config.intervals.invoke_timeout);
        self.deadlines.set_invoke(after(now, timeout));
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

    /// One bucket, by state and command. The permit goes with the message
    /// to an owner, or is dropped here.
    fn dispatch(&mut self, received: Received, permit: OwnedSemaphorePermit) {
        let (command, payload, shape) = match received {
            Received::Request { command, payload } => (command, payload, Shape::Request),
            Received::Response { command, payload } => (command, payload, Shape::Response),
            Received::Notification { command, payload } => (command, payload, Shape::Notification),
        };
        let Some(command) = Command::from_wire(command) else {
            // Ingress admits only the ten; a reader that let another through
            // is a defect, and the session is refused all the same.
            self.close(self.form_end());
            return;
        };
        match std::mem::replace(&mut self.state, State::Closing) {
            State::Handshaking(role) => self.handshaking(role, command, shape, &payload, permit),
            State::Established(session) => {
                self.state = State::Established(session.clone());
                self.established(&session, command, shape, payload, permit);
            }
            State::Closing => {}
        }
    }

    /// `Handshaking`: the only bucket accepted is the 1001 of this
    /// session's direction.
    fn handshaking(
        &mut self,
        role: Role,
        command: Command,
        shape: Shape,
        payload: &[u8],
        permit: OwnedSemaphorePermit,
    ) {
        match (role, command, shape) {
            (Role::Inbound, Command::Handshake, Shape::Request) => {
                self.inbound_request(payload, permit);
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
                Shape::Response,
            ) => self.outbound_response(nonce, aim, reply, payload, permit),
            (role, _, _) => {
                tracing::debug!(id = ?self.id, ?command, "a bucket before the handshake; refused");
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

    fn inbound_request(&mut self, payload: &[u8], permit: OwnedSemaphorePermit) {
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
        // The response goes ahead of anything an owner may send.
        let tip = self.shared.tip.borrow().clone();
        let disclosure = self.shared.owners.peers.disclosure(self.connector);
        let Some(bucket) = handshake::response_bucket(network_id, tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if let Err(refused) = self.shared.send_bytes(self.id, bucket) {
            self.unsent(&refused);
            return;
        }
        self.advertised.advertise(tip.caps);
        self.deadlines.clear_handshake();
        let Some(session) = self.establish() else {
            return;
        };
        self.shared.owners.sync.claim(
            &session,
            checked.sync,
            ClaimCarrier::Handshake,
            Taken::new(permit),
        );
    }

    fn outbound_response(
        &mut self,
        nonce: InFlightNonce,
        aim: DialAim,
        reply: oneshot::Sender<Result<DialOutcome, DialEnd>>,
        payload: &[u8],
        permit: OwnedSemaphorePermit,
    ) {
        // The response arrived: the nonce leaves the set.
        drop(nonce);
        let network_id = self.shared.config.network_id;
        let (checked, list) = match handshake::check_response(payload, network_id, self.connector) {
            Ok(ok) => ok,
            Err(end) => {
                self.close_answering(reply, end);
                return;
            }
        };
        self.deadlines.clear_invoke();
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
                self.shared.owners.sync.claim(
                    &session,
                    checked.sync.clone(),
                    ClaimCarrier::Handshake,
                    Taken::new(permit),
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

    /// The handshake completed: lift the ingress cap, fire the gap, mark
    /// the row, tell the owners, draw the first timed sync.
    fn establish(&mut self) -> Option<Established> {
        let caps = ReceiveCaps::new(self.tip_caps());
        let session = self.shared.establish(self.id, caps.clone())?;
        self.reader.complete_handshake(caps.clone());
        self.caps = Some(caps);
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

    /// `Established`: the dispatch table (brief §7.2).
    fn established(
        &mut self,
        session: &Established,
        command: Command,
        shape: Shape,
        payload: Vec<u8>,
        permit: OwnedSemaphorePermit,
    ) {
        match (command, shape) {
            (Command::Handshake, _) => {
                tracing::debug!(id = ?self.id, "a second handshake on an established session; refused");
                self.close(handshake::form_failure());
            }
            (Command::TimedSync, Shape::Request) => {
                self.timed_sync_request(session, &payload, permit)
            }
            (Command::TimedSync, Shape::Response) => {
                self.timed_sync_response(session, &payload, permit);
            }
            (Command::TimedSync, Shape::Notification) => self.close(handshake::form_failure()),
            (Command::NewTransactions, Shape::Notification) => {
                match NewTransactions::load(&payload) {
                    Ok(batch) => self.shared.owners.relay.new_transactions(
                        session,
                        batch,
                        Taken::new(permit),
                    ),
                    Err(_) => self.close(handshake::form_failure()),
                }
            }
            (Command::GetTxpoolComplement, Shape::Notification) => {
                match GetTxpoolComplement::load(&payload) {
                    Ok(request) => self.shared.owners.relay.txpool_complement(
                        session,
                        request,
                        Taken::new(permit),
                    ),
                    Err(_) => self.close(handshake::form_failure()),
                }
            }
            (Command::ResponseTxpoolComplement, Shape::Notification) => {
                match ResponseTxpoolComplement::load(&payload) {
                    Ok(reply) => {
                        self.shared
                            .owners
                            .relay
                            .txpool_refill(session, reply, Taken::new(permit))
                    }
                    Err(_) => self.close(handshake::form_failure()),
                }
            }
            (Command::NewCompactBlock, Shape::Notification) => {
                self.to_sync(session, SyncInbound::NewCompactBlock(payload), permit)
            }
            (Command::RequestCompactMissingTx, Shape::Notification) => self.to_sync(
                session,
                SyncInbound::RequestCompactMissingTx(payload),
                permit,
            ),
            (Command::RequestHeaders, Shape::Notification) => {
                self.to_sync(session, SyncInbound::RequestHeaders(payload), permit);
            }
            (Command::ResponseHeaders, Shape::Notification) => {
                self.to_sync(session, SyncInbound::ResponseHeaders(payload), permit);
            }
            (Command::RequestBodies, Shape::Notification) => {
                self.to_sync(session, SyncInbound::RequestBodies(payload), permit);
            }
            (Command::ResponseBodies, Shape::Notification) => {
                self.to_sync(session, SyncInbound::ResponseBodies(payload), permit);
            }
            (Command::NewBundle, Shape::Notification) => {
                self.to_sync(session, SyncInbound::NewBundle(payload), permit);
            }
            (Command::RequestBundleBodies, Shape::Notification) => {
                self.to_sync(session, SyncInbound::RequestBundleBodies(payload), permit);
            }
            (Command::ResponseBundleBodies, Shape::Notification) => {
                self.to_sync(session, SyncInbound::ResponseBundleBodies(payload), permit);
            }
            (
                Command::NewTransactions
                | Command::GetTxpoolComplement
                | Command::ResponseTxpoolComplement
                | Command::NewCompactBlock
                | Command::RequestCompactMissingTx
                | Command::RequestHeaders
                | Command::ResponseHeaders
                | Command::RequestBodies
                | Command::ResponseBodies
                | Command::NewBundle
                | Command::RequestBundleBodies
                | Command::ResponseBundleBodies,
                Shape::Request | Shape::Response,
            ) => {
                tracing::debug!(id = ?self.id, ?command, "a notification command framed as an invoke; refused");
                self.close(handshake::form_failure());
            }
        }
    }

    fn to_sync(&self, session: &Established, message: SyncInbound, permit: OwnedSemaphorePermit) {
        self.shared
            .owners
            .sync
            .message(session, message, Taken::new(permit));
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
    ///   frame's permit, so the session reads the peer's next frame only
    ///   once the sync owner has taken the claim (§7.7); a peer that sends
    ///   1002s faster waits on its own session.
    ///
    /// `--p2p-disclose-early` draws afresh on every request while it runs.
    /// That is the operator's local choice for a node bootstrapping its own
    /// lists, not a peer's lever.
    fn timed_sync_request(
        &mut self,
        session: &Established,
        payload: &[u8],
        permit: OwnedSemaphorePermit,
    ) {
        let Ok(request) = TimedSyncRequest::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        let tip = self.shared.tip.borrow().clone();
        let disclosure = self.shared.owners.peers.disclosure(self.connector);
        let Some(bucket) = handshake::timed_sync_response_bucket(tip.sync, disclosure) else {
            self.close(DialEnd::local_close_after_channel());
            return;
        };
        if let Err(refused) = self.shared.send_bytes(self.id, bucket) {
            self.unsent(&refused);
            return;
        }
        // The peer reads this tip from here, but what it sent before
        // reading it may still be on the wire: the tip joins the floor.
        self.advertised.advertise(tip.caps);
        self.shared.owners.sync.claim(
            session,
            request.payload_data,
            ClaimCarrier::TimedSync,
            Taken::new(permit),
        );
    }

    /// The response to this session's own 1002. With no request
    /// outstanding it is a form failure (PWD-B1).
    fn timed_sync_response(
        &mut self,
        session: &Established,
        payload: &[u8],
        permit: OwnedSemaphorePermit,
    ) {
        if !self.deadlines.invoke_pending() {
            tracing::debug!(id = ?self.id, "a timed-sync response with no request outstanding; refused");
            self.close(handshake::form_failure());
            return;
        }
        let Ok(response) = TimedSyncResponse::load(payload) else {
            self.close(handshake::form_failure());
            return;
        };
        self.deadlines.clear_invoke();
        // The peer answered after reading everything sent before our 1002:
        // the tips advertised before it are released.
        self.advertised.timed_sync_answered();
        let TimedSyncResponse {
            payload_data,
            local_peerlist_new,
        } = response;
        let sync: CoreSyncData = payload_data;
        self.shared
            .owners
            .sync
            .claim(session, sync, ClaimCarrier::TimedSync, Taken::new(permit));
        self.shared
            .owners
            .peers
            .list_received(session, local_peerlist_new);
        self.draw_timed_sync();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Request,
    Response,
    Notification,
}

/// A reply to a waiter that may have gone: the dial's task was dropped at
/// stop, or the connector stopped waiting on the gap. Nothing to do.
fn answer<T>(sent: Result<(), T>) {
    if let Err(_gone) = sent {}
}
