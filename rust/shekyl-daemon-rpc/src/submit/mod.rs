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
pub use reply::OriginHold;
pub use verify::VerifyReject;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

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
    door: Box<dyn OfferDoor>,
    caller: SubmitCaller,
    turn: tokio::sync::Mutex<()>,
}

impl Place {
    fn new(door: impl OfferDoor + 'static, caller: SubmitCaller) -> Arc<Self> {
        Arc::new(Self {
            door: Box::new(door),
            caller,
            turn: tokio::sync::Mutex::new(()),
        })
    }
}

/// The node's pool doors and its engine, installed by the node's open.
struct Installed {
    doors: DoorMaker,
    /// The operator's one place: every host connection offers through the
    /// one operator's bound.
    host: Arc<Place>,
    engine: Arc<SubmitEngine>,
    /// Dropped with the installation, which ends every submit still waiting.
    open: watch::Sender<()>,
}

fn installed() -> &'static Mutex<Option<Installed>> {
    static INSTALLED: OnceLock<Mutex<Option<Installed>>> = OnceLock::new();
    INSTALLED.get_or_init(|| Mutex::new(None))
}

/// Install the node's pool doors and engine: what every RPC connection
/// makes its door with, and what `tx_submit` runs.
pub fn install_production(doors: DoorMaker, engine: SubmitEngine) {
    *installed().lock().unwrap_or_else(PoisonError::into_inner) = Some(Installed {
        host: Place::new(doors.operator(), SubmitCaller::Owner),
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
    *installed().lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// One RPC connection's own place at the pool. It goes with the connection,
/// or with the connection's submit still running when that ends.
pub struct SubmitConnection(Arc<Place>);

#[cfg(test)]
impl SubmitConnection {
    /// Take the connection's turn, as a submit being parsed and offered
    /// holds it: the connection's next submit waits for it.
    pub(crate) fn hold_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.turn.try_lock().expect("no submit holds the turn")
    }
}

/// Whether the installed engine holds `txid` as queued and not judged.
#[cfg(test)]
pub(crate) fn pending(txid: &shekyl_types::TxHash) -> bool {
    installed()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .is_some_and(|installed| installed.engine.pending(txid))
}

/// A door for a new RPC connection, when the node has installed its pool.
#[must_use]
pub fn connection() -> Option<Arc<SubmitConnection>> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let installed = installed().lock().unwrap_or_else(PoisonError::into_inner);
    let doors = &installed.as_ref()?.doors;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    Some(Arc::new(SubmitConnection(Place::new(
        doors.outside(Outside::Rpc(id)),
        SubmitCaller::Foreign,
    ))))
}

/// Serve one connection with its own door: every request on it carries the
/// connection's [`SubmitConnection`].
pub(crate) fn per_connection(app: axum::Router) -> axum::Router {
    match connection() {
        Some(conn) => app.layer(axum::Extension(conn)),
        None => app,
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
/// door; anyone else through their connection's own; each one offer at a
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
/// The pool's proof workers bound the verification, and the connection
/// ceiling bounds the sources (Step 0: the F39 gate is gone).
///
/// # Errors
///
/// `submit.too-many-pending` (`OverResourceBound`) when the caller's
/// queued offers already hold its share of the pool.
/// `daemon.internal` (stage `submit`) for an engine fault, a pool not yet
/// installed, or a lost task; the specifics are in the daemon's log.
pub async fn tx_submit(
    host: bool,
    conn: Option<Arc<SubmitConnection>>,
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
    let production = installed()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|installed| {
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
        let Some(conn) = conn else {
            return Err(fault("the connection has no pool door"));
        };
        Arc::clone(&conn.0)
    };
    let submit = tokio::spawn(async move {
        let answered = async {
            let offered = {
                let _turn = place.turn.lock().await;
                let at = Arc::clone(&place);
                tokio::task::spawn_blocking(move || engine.offer(&tx, at.caller, &*at.door)).await?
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
                crate::methods::codes::SUBMIT_TOO_MANY_PENDING,
                "this connection's submissions waiting for a verdict already hold its share \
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
