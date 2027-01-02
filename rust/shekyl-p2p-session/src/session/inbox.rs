// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an owner hands the session, and the places that come back
//! (`SESSION_OWNER_ROUND.md`, `LO-1`, `LO-3`).
//!
//! The task serves the inbox at every wait. A notice comes back through
//! one match on [`HeldNotice`], sent or not taken.

use std::sync::Arc;
use std::time::Duration;

use shekyl_levin::Command;
use shekyl_link::Place;
use shekyl_timing_engine::Clock;

use crate::door::{AskHand, Asks, Door, Hand, HeldNotice, Inbox, KeyDoor, RelayDoor, SyncDoor};
use crate::handle::Control;
use crate::link::{self, Back, Untaken};
use crate::place::{
    Handed, NoticeKind, NoticePlace, RelayPlace, RelayPlaces, RequestKind, RequestPlace,
    StemVerdict, SyncPlace, SyncPlaces,
};

use super::{Lease, State, Task};

impl<'a, C, A> Task<'a, C, A>
where
    C: Clock + Clone + Send + Sync + 'static,
    A: Asks,
{
    /// One message from an owner: a hand-over, an answer, or a lease's
    /// end.
    pub(super) fn serve_inbox(&mut self, message: Inbox<A>) {
        let now = self.link_now();
        let hand = match message {
            Inbox::Ask(AskHand {
                place,
                request,
                payload,
                answer,
                key,
            }) => {
                if let Err((untaken, place)) =
                    self.link.request(now, place, request, payload, answer, key)
                {
                    self.untaken(untaken, place);
                }
                return;
            }
            Inbox::Hand(hand) => hand,
        };
        match hand {
            Hand::Notice {
                place,
                notice,
                payload,
            } => match self.link.start(now, place, payload, notice) {
                Ok(()) => {}
                Err((untaken @ Untaken::IdsSpent, place)) => self.untaken(untaken, place),
                Err((untaken, place)) => {
                    // A stem's line does not name its session: that is
                    // the stem's successor (`RPC_CHANNEL.md` §6.4).
                    if matches!(notice, HeldNotice::Stem(_)) {
                        tracing::debug!(?untaken, "a stem over its cap was not taken");
                    } else {
                        tracing::debug!(
                            id = ?self.id,
                            command = ?notice.command(),
                            ?untaken,
                            "a notice over its cap was not taken"
                        );
                    }
                    self.give_back(notice, None, place);
                }
            },
            Hand::Answer {
                owed,
                command,
                payload,
                under,
            } => {
                if let Err(untaken) = self.link.answer(now, owed, command, payload, under) {
                    tracing::debug!(id = ?self.id, ?command, ?untaken, "an answer over its cap; closing");
                    self.close_untaken(untaken);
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
    pub(super) fn sync_door(&self) -> Arc<SyncDoor<A>> {
        Arc::new(SyncDoor(Arc::clone(&self.door)))
    }

    /// The door the relay holds its tokens through.
    pub(super) fn relay_door(&self) -> Arc<RelayDoor<A>> {
        Arc::new(RelayDoor(Arc::clone(&self.door)))
    }

    /// A notice's place, back to its owner. `sent_at` is when the last
    /// cell was cut; `None` is "not taken", and the session stays open.
    fn give_back(&mut self, notice: HeldNotice, sent_at: Option<Duration>, place: Place) {
        let State::Established(session) = &self.state else {
            // The session is closing: the places end with it.
            return;
        };
        let handed = match sent_at {
            Some(_) => Handed::Sent,
            None => Handed::NotTaken,
        };
        let (sync, relay) = (&self.owners.sync, &self.owners.relay);
        match notice {
            HeldNotice::Fluff => {
                relay.returned(
                    session,
                    RelayPlace::Fluff(NoticePlace::new(place, self.relay_door()), handed),
                );
            }
            HeldNotice::CompactBlock => {
                sync.returned(
                    session,
                    SyncPlace::CompactBlock(NoticePlace::new(place, self.sync_door()), handed),
                );
            }
            HeldNotice::Bundle(key) => {
                sync.returned(
                    session,
                    SyncPlace::Bundle(NoticePlace::new(place, self.sync_door()), handed, key),
                );
            }
            HeldNotice::Stem(key) => {
                let place = NoticePlace::new(place, self.relay_door());
                let verdict = match sent_at {
                    Some(at) => StemVerdict::Finished { at: link::tick(at) },
                    None => StemVerdict::NotSent,
                };
                relay.returned(
                    session,
                    RelayPlace::Stem {
                        key,
                        verdict,
                        place,
                    },
                );
            }
        }
    }

    /// A place that came back from the scheduler, to its owner.
    pub(super) fn deliver(&mut self, back: Back) {
        let Back::Notice { notice, at, place } = back;
        self.give_back(notice, Some(at), place);
    }

    /// Every owner's places on this session, out of the session's hands.
    pub(super) fn hand_out_places(&mut self) -> (SyncPlaces<A::Sync>, RelayPlaces<A::Relay>) {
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
        };
        (sync, relay)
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
