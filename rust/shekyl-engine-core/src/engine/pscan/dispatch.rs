// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The tick the persona scan's task gives its feed at the end of every
//! sweep: the tip the sweep fetched and the evidence the saved scan holds.
//! The stake lifecycle's owner is fed through it
//! ([`OwnerFeed`](super::owner_feed::OwnerFeed)); the scan task is generic
//! over [`DispatchTick`], so its loop tests run with the no-op.

use std::collections::BTreeSet;

use shekyl_types::{ChainCount, PCanonicalId};
use tokio_util::sync::CancellationToken;

use super::end_date::StakeScan;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a tick failed. A node's answer to a submit is an event of the
/// owner's, never an error here; the sweep treats a failed tick like any
/// other transient sweep failure (log, retry next tick).
#[derive(Debug, thiserror::Error)]
pub(crate) enum DispatchError {
    /// The wallet's ledger owner has stopped: the wallet is closing.
    #[error("{0}")]
    LedgerStopped(#[from] crate::engine::ledger_owner::LedgerStopped),
}

// ---------------------------------------------------------------------------
// The tick
// ---------------------------------------------------------------------------

/// The evidence one tick reads.
///
/// `scan` is the saved scan's one evidence value: its frontier, every live
/// funding output, and the personas whose JoinMarket post it matched. The
/// end-date judge reads it, and so do the two retires. The three pending
/// kinds settle against different on-chain facts: a bond post is observed
/// directly, by its match; a claim, drain, or exit through the funding it
/// reserved, every input leaving the live set. Crossing the two would retire
/// a live drain because its persona's *bond post* confirmed, a different
/// transaction entirely, so a match lands only a post.
pub(crate) struct TickEvidence<'a> {
    /// The saved scan's evidence (`StakeScan::from_saved`), from our own
    /// verified, exhaustive scan behind the finality horizon, never a daemon
    /// claim.
    pub(crate) scan: &'a StakeScan,
    /// Personas the sealed scan has durably retired.
    pub(crate) retired: &'a BTreeSet<PCanonicalId>,
}

/// The sweep-facing seam for the end-of-sweep dispatch tick: the driving
/// task (`run_pscan_task`) is generic over it, so the loop tests run with
/// the `impl DispatchTick for ()` no-op and never build a feed.
pub(crate) trait DispatchTick: Send + 'static {
    /// Run one tick at the end of a pscan sweep.
    fn on_tick(
        &mut self,
        tip: ChainCount,
        evidence: TickEvidence<'_>,
        cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = Result<(), DispatchError>> + Send;
}

/// The no-dispatch no-op — for pscan loop tests that exercise the scan and
/// never the dispatch path.
impl DispatchTick for () {
    async fn on_tick(
        &mut self,
        _tip: ChainCount,
        _evidence: TickEvidence<'_>,
        _cancel: &CancellationToken,
    ) -> Result<(), DispatchError> {
        Ok(())
    }
}
