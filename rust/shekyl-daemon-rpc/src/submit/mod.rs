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

pub mod engine;
pub mod facts;
pub mod phase_a;
mod possession;
pub mod reply;
pub mod verify;
pub use engine::{classify, EngineFault, OfferDoor, RelayNudge, SubmitCaller, SubmitEngine};
pub use facts::{
    BondProbe, FactsUnread, FreshRefusals, KeyImageConflict, OriginPublication, Probes,
    ReferenceFacts, SubmitFacts,
};
pub use phase_a::{parse_submission, ParsedSubmission, PhaseAReject, SubmitTxKind};
pub use reply::OriginHold;
pub use verify::{VerifyFailure, VerifyReject};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use shekyl_mempool::owner::{DoorMaker, Outside, OutsideDoor};

/// The node's pool doors and its engine, installed by the node's open.
struct Installed {
    doors: DoorMaker,
    engine: Arc<SubmitEngine>,
}

fn installed() -> &'static Mutex<Option<Installed>> {
    static INSTALLED: OnceLock<Mutex<Option<Installed>>> = OnceLock::new();
    INSTALLED.get_or_init(|| Mutex::new(None))
}

/// Install the node's pool doors and engine: what every RPC connection
/// makes its door with, and what `tx_submit` runs.
pub fn install_production(doors: DoorMaker, engine: SubmitEngine) {
    *installed().lock().unwrap_or_else(PoisonError::into_inner) = Some(Installed {
        doors,
        engine: Arc::new(engine),
    });
}

/// Remove the installation (the node's stop).
pub fn clear_production() {
    *installed().lock().unwrap_or_else(PoisonError::into_inner) = None;
}

fn production() -> Option<(DoorMaker, Arc<SubmitEngine>)> {
    installed()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|installed| (installed.doors.clone(), Arc::clone(&installed.engine)))
}

/// One RPC connection's door at the pool, and the turn its submits take:
/// one at a time, so a connection's second submit waits for its first
/// rather than being ignored past the connection's bound. Dropped with the
/// connection, which takes its waiting offers with it.
pub struct SubmitConnection {
    door: OutsideDoor,
    turn: tokio::sync::Mutex<()>,
}

/// A door for a new RPC connection, when the node has installed its pool.
#[must_use]
pub fn connection() -> Option<Arc<SubmitConnection>> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let (doors, _) = production()?;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    Some(Arc::new(SubmitConnection {
        door: doors.outside(Outside::Rpc(id)),
        turn: tokio::sync::Mutex::new(()),
    }))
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
/// door; anyone else through their connection's own, one submit at a time.
/// The pool's proof workers bound the verification, and the connection
/// ceiling bounds the sources (Step 0: the F39 gate is gone).
///
/// # Errors
///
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
    let Some((doors, engine)) = production() else {
        return Err(fault("the pool is not open"));
    };
    let joined = if host {
        let door = doors.operator();
        tokio::task::spawn_blocking(move || engine.submit(&tx, SubmitCaller::Owner, &door)).await
    } else {
        let Some(conn) = conn else {
            return Err(fault("the connection has no pool door"));
        };
        let turn = Arc::clone(&conn);
        let _turn = turn.turn.lock().await;
        tokio::task::spawn_blocking(move || engine.submit(&tx, SubmitCaller::Foreign, &conn.door))
            .await
    };
    match joined {
        Ok(Ok(verdict)) => Ok(verdict),
        Ok(Err(engine_fault)) => {
            tracing::error!(%engine_fault, "submit engine internal fault");
            Err(fault("the submission engine faulted"))
        }
        Err(join_error) => {
            tracing::error!(%join_error, "submit task join failure");
            Err(fault("the submission task did not finish"))
        }
    }
}
