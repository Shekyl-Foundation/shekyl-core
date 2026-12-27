// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The Rust transaction-**admission engine**: the submit path's verdict
//! authority (`docs/design/DAEMON_SUBMIT_VERDICT.md` §3).
//!
//! **The pool's door is the only judge** (Step 0, ruled 2026-11-23). Rust
//! owns the parse and the verdict's naming; the pool's owner owns the
//! judgement.
//!
//! - **Phase A** ([`phase_a`]): hex decode, size cap, `shekyl-wire` parse,
//!   canonical-encoding check, `validate()`, coinbase refusal, pool-policy
//!   statics, key-image domain, canonical txid, and the Reinstate refusal
//!   (rule-21). Any failure is `Rejected{Malformed}` before the pool.
//! - **The possession pre-gate** for a Release (§8.7.1.1 UB0).
//! - **One offer** at the pool's owner, through the caller's door. The owner
//!   reads the facts when it takes the offer (keyed lookups only) and again
//!   when it applies the door's verdict, and the engine names the wire
//!   verdict from the answer and both readings ([`engine`]).
//! - **Queued**: an offer the pool cannot judge at once is answered
//!   `queued` at once, and judged in its turn. One pending offer per txid:
//!   the same bytes offered again answer `queued` until the verdict.
//! - **A source is a client key** ([`ClientPlace`]), not a connection: every
//!   session of a key offers through one door under one bound, and a queued
//!   offer outlives the session that made it.

pub mod engine;
pub mod facts;
pub mod phase_a;
mod possession;
pub mod reply;
pub mod verify;
pub use engine::{
    classify, EngineFault, NoVerdict, OfferDoor, Offered, RelayNudge, SubmitCaller, SubmitEngine,
};
pub use facts::{
    BondProbe, FactsUnread, KeyImageConflict, OriginPublication, Probes, ReferenceFacts,
    SubmitFacts,
};
pub use phase_a::{parse_submission, ParsedSubmission, PhaseAReject, SubmitTxKind};
pub use reply::{OriginHold, OriginRead, RelayStopped};
pub use verify::VerifyReject;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use shekyl_mempool::owner::{DoorMaker, Outside};
use tokio::sync::watch;

/// Where one source's submits go: its door at the pool, the tier it is told
/// as, and the turn its submits take to be parsed and offered, one at a
/// time, so a source has one blocking thread at most. The turn ends with
/// the offer. It never covers the wait for the pool: a submit being judged
/// would then hold the source's next ones, which the pool has not seen and
/// so cannot queue. An offer keeps its bytes charged to the door's bound,
/// one message's worth, until it is judged; an offer past that bound is
/// refused, never held.
struct Place {
    /// Taken by [`Place::close`]. A submission that still holds this place
    /// finds it gone and does not offer.
    door: Mutex<Option<Box<dyn OfferDoor>>>,
    caller: SubmitCaller,
    turn: tokio::sync::Mutex<()>,
}

impl Place {
    fn new(door: impl OfferDoor + 'static, caller: SubmitCaller) -> Arc<Self> {
        Arc::new(Self {
            door: Mutex::new(Some(Box::new(door))),
            caller,
            turn: tokio::sync::Mutex::new(()),
        })
    }

    /// Drop the door. The owner drops what this source has waiting. An offer
    /// a worker already holds finishes on its own.
    fn close(&self) {
        drop(
            self.door
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Offer through the door, or [`Offered::key_removed`] once [`Self::close`]
    /// has taken it. The door stays put for the offer, so a close waits until
    /// this send is in the owner's inbox and then drops what is still waiting.
    fn offer_through(&self, engine: &crate::submit::SubmitEngine, tx: &[u8]) -> Offered {
        let guard = self.door.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.as_ref() {
            Some(door) => engine.offer(tx, self.caller, door.as_ref()),
            None => Offered::key_removed(tx.len()),
        }
    }
}

/// The node's pool doors and its engine, installed by the node's open.
struct Installed {
    doors: DoorMaker,
    /// The operator's one place: every host connection offers through the
    /// one operator's bound.
    host: Arc<Place>,
    /// Each foreign caller's one place, by its client key's fingerprint:
    /// made at the key's first session and kept until the key is removed
    /// ([`forget_client`]) or the installation goes, so what it has queued
    /// outlives its sessions. Only an enrolled key has one, so the keys the
    /// operator enrolled bound the map.
    clients: HashMap<[u8; 32], Arc<Place>>,
    /// The next client's number at the pool ([`Outside::Rpc`]). The pool is
    /// never told a fingerprint, and a key removed and enrolled again is a
    /// new source: what is left of the old one ends without touching it.
    next: u64,
    engine: Arc<SubmitEngine>,
    /// Dropped with the installation, which ends every submit still waiting.
    open: watch::Sender<()>,
}

fn installed() -> MutexGuard<'static, Option<Installed>> {
    static INSTALLED: OnceLock<Mutex<Option<Installed>>> = OnceLock::new();
    INSTALLED
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Install the node's pool doors and engine: what every client key's door
/// is made with, and what `tx_submit` runs.
pub fn install_production(doors: DoorMaker, engine: SubmitEngine) {
    *installed() = Some(Installed {
        host: Place::new(doors.operator(), SubmitCaller::Owner),
        clients: HashMap::new(),
        next: 1,
        doors,
        engine: Arc::new(engine),
        open: watch::Sender::new(()),
    });
}

/// Remove the installation, and end every submit still waiting with
/// [`EngineFault::PoolStopped`]. The server's stop does this before it
/// drains, so no call outlives the server for an answer the pool owes. The
/// node's stop does it again for a node that served no RPC. A queued offer
/// has no call waiting: the pool's stop drops it.
pub fn clear_production() {
    *installed() = None;
}

/// One foreign caller's place at the pool: its client key's, shared by every
/// session the key holds. What a session queues there waits on after the
/// session closes.
#[derive(Clone)]
pub struct ClientPlace(Arc<Place>);

#[cfg(test)]
impl ClientPlace {
    /// Take the place's turn, as a submit being parsed and offered holds
    /// it: the key's next submit waits for it.
    pub(crate) fn hold_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.turn.try_lock().expect("no submit holds the turn")
    }
}

/// Whether the installed engine holds `txid` as queued and not judged.
#[cfg(test)]
pub(crate) fn pending(txid: &shekyl_types::TxHash) -> bool {
    installed()
        .as_ref()
        .is_some_and(|installed| installed.engine.pending(txid))
}

/// The place of the client key `fingerprint`, made if this is its first
/// session; `None` when the node has not installed its pool. Asked as the
/// session registers, under the sessions' lock, where the key's enrollment
/// is read again: a key being removed gets no place after
/// [`forget_client`].
#[must_use]
pub fn client_place(fingerprint: [u8; 32]) -> Option<ClientPlace> {
    let mut installed = installed();
    let Installed {
        doors,
        clients,
        next,
        ..
    } = installed.as_mut()?;
    let place = clients.entry(fingerprint).or_insert_with(|| {
        let id = *next;
        *next += 1;
        Place::new(doors.outside(Outside::Rpc(id)), SubmitCaller::Foreign)
    });
    Some(ClientPlace(Arc::clone(place)))
}

/// The client key `fingerprint` was removed. Its door closes now, and what
/// it has queued is dropped, even while a submission already handed to a
/// worker still holds this place. That submission finishes. A later offer
/// through the place is refused: the key is gone.
pub fn forget_client(fingerprint: &[u8; 32]) {
    let removed = installed()
        .as_mut()
        .and_then(|installed| installed.clients.remove(fingerprint));
    if let Some(place) = removed {
        place.close();
    }
}

/// `tx_submit { body }`: the daemon's atomic verdict on one transaction
/// (`DAEMON_SUBMIT_VERDICT.md` §2). A verdict is an answer, `rejected`
/// included; a refusal of the call is the absence of one (Two Generals),
/// which a client holds and resubmits.
///
/// The caller's tier is the Dandelion++ embargo boundary (§3.1): anyone but
/// the host's administrator sees only what is public, so the call cannot
/// probe a stem entry (RT-O9.3). The host offers through the operator's
/// door; anyone else through their client key's own; each one offer at a
/// time.
///
/// Only the parse and the offer take a blocking thread. The call waits for
/// the pool only while the offer is being judged: the node current and a
/// proof worker free for it. Otherwise the pool keeps the offer and the call
/// answers `queued` at once; the same bytes offered again collect the
/// verdict. A caller that hangs up does not cut the submit short: the
/// method finishes, and its connection is counted until it has
/// (`RPC_CHANNEL.md` §6.3). The submit is a task of its own, so a revoked
/// session's dropped call does not cut it short either.
///
/// The pool's proof workers bound the verification, and the enrolled keys
/// bound the sources (Step 0: the F39 gate is gone).
///
/// # Errors
///
/// `bound.queued` (`OverResourceBound`) when the caller's
/// queued offers already hold its share of the pool.
/// `daemon.internal` (stage `submit`) for an engine fault, a pool not yet
/// installed, or a lost task; the specifics are in the daemon's log.
pub async fn tx_submit(
    host: bool,
    client: Option<ClientPlace>,
    tx: Vec<u8>,
) -> Result<shekyl_rpc_types::wire::tx::Verdict, shekyl_rpc_types::errors::RpcError> {
    use shekyl_rpc_types::errors::{Diagnostic, ErrorClass, RpcError};
    let fault = |what: &str| {
        RpcError::new(
            ErrorClass::Internal,
            Diagnostic::new(crate::methods::codes::DAEMON_INTERNAL, what).param("stage", "submit"),
        )
    };
    tracing::debug!(bytes = tx.len(), "submit received");
    let production = installed().as_ref().map(|installed| {
        (
            Arc::clone(&installed.host),
            Arc::clone(&installed.engine),
            installed.open.subscribe(),
        )
    });
    let Some((operator, engine, mut open)) = production else {
        return Err(fault("the pool is not open"));
    };
    let place = if host {
        operator
    } else {
        let Some(ClientPlace(place)) = client else {
            return Err(fault("the caller has no place at the pool"));
        };
        place
    };
    let submit = tokio::spawn(async move {
        let answered = async {
            let offered = {
                let _turn = place.turn.lock().await;
                let at = Arc::clone(&place);
                tokio::task::spawn_blocking(move || at.offer_through(&engine, &tx)).await?
            };
            // The turn is over: the source's next submit reaches the pool
            // while this one is judged, and is queued there or judged too.
            Ok(offered.answered().await)
        };
        tokio::select! {
            biased;
            answered = answered => answered,
            // It never changes: this is the installation going.
            _gone = open.changed() => Ok(Err(EngineFault::PoolStopped.into())),
        }
    });
    match submit.await.and_then(|submit| submit) {
        Ok(Ok(verdict)) => Ok(verdict),
        Ok(Err(NoVerdict::TooManyPending)) => Err(RpcError::new(
            ErrorClass::OverResourceBound,
            Diagnostic::new(
                crate::methods::codes::BOUND_QUEUED,
                "this client's transactions waiting for a verdict already hold its share \
                 of the pool: send it again once one of them is judged",
            ),
        )),
        Ok(Err(NoVerdict::Fault(engine_fault))) => {
            tracing::error!(%engine_fault, "submit engine internal fault");
            Err(fault("the submission engine faulted"))
        }
        Err(join_error) => {
            tracing::error!(%join_error, "submit task join failure");
            Err(fault("the submission task did not finish"))
        }
    }
}
