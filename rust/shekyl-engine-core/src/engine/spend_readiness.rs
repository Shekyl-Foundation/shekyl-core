// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a spend can be served now, and the copy of it the balance reads
//! (`CA-7`).
//!
//! A spendable output is spendable *now* only when the wallet's curve tree
//! can serve its membership path: the tree has ingested through the spend's
//! reference block, and it holds the output registered and resolved. The
//! send's selection and the balance decide this by one predicate,
//! [`SpendReadiness::serves`], so the money the balance shows as spendable is
//! the money a send can select, and the rest shows as still syncing.
//!
//! The selection reads the readiness from the curve-tree actor for each
//! build. The balance reads the [`PublishedReadiness`] without a round-trip,
//! and the actor keeps it honest: see that type.

use std::sync::{Arc, PoisonError, RwLock};

use shekyl_curve_tree::{BlockHeight, ClientError, CurveTreeClient, Gindex, OneTimePubkey};
use shekyl_engine_state::{SpendHorizon, TransferDetails};

/// `(gindex, O)` per output the tree can assemble a path for now.
pub(crate) type SpendReadySet = std::collections::BTreeSet<(Gindex, OneTimePubkey)>;

/// How far the tree has ingested, and every output it can assemble a path
/// for, read from one client in one handler so the two describe one state.
#[derive(Debug, Default)]
pub(crate) struct SpendReadiness {
    /// The tree's last ingested height
    /// ([`CurveTreeClient::ingested_tip_height`]); `None` when it is fresh
    /// and covers nothing.
    pub(crate) covered_through: Option<BlockHeight>,
    /// Every output registered under its key and resolved to a drained
    /// position ([`CurveTreeClient::spend_ready`]).
    pub(crate) ready: SpendReadySet,
}

impl SpendReadiness {
    /// Read `client`'s readiness.
    ///
    /// # Errors
    ///
    /// [`ClientError::Poisoned`]: the registry may not match the store.
    pub(crate) fn read(client: &CurveTreeClient) -> Result<Self, ClientError> {
        Ok(Self {
            covered_through: client.ingested_tip_height(),
            ready: client.spend_ready()?,
        })
    }

    /// Whether the tree has ingested through `height`.
    pub(crate) fn covers(&self, height: BlockHeight) -> bool {
        self.covered_through.is_some_and(|tip| height <= tip)
    }

    /// Whether a spend at `horizon` can be served `td`'s path: the tree has
    /// reached the horizon's reference block, and it holds the output.
    pub(crate) fn serves(&self, horizon: SpendHorizon, td: &TransferDetails) -> bool {
        horizon
            .reference()
            .is_some_and(|reference| self.covers(reference))
            && self.ready.contains(&super::ownership::owned_output(td))
    }
}

/// The [`SpendReadiness`] the balance reads, shared by every clone of the
/// curve-tree handle.
///
/// What is published never claims more than the tree serves. A tree change
/// that can take readiness away (a rollback, an in-place rebuild, an offer's
/// sweep) publishes the readiness it leaves inside the same actor handler,
/// on success and on failure alike. A client that cannot read its readiness,
/// such as one a failed rollback poisoned, publishes `None`. The changes that
/// only add (an ingested block, a registration) leave the copy as it was,
/// and the refresh publishes once its ingest is done. `None` before the
/// first publication, and once the actor has stopped, means nothing is
/// ready.
#[derive(Clone, Default)]
pub(crate) struct PublishedReadiness(Arc<RwLock<Option<Arc<SpendReadiness>>>>);

impl PublishedReadiness {
    /// Replace the published readiness.
    pub(crate) fn publish(&self, readiness: Option<Arc<SpendReadiness>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = readiness;
    }

    /// The readiness last published.
    pub(crate) fn read(&self) -> Option<Arc<SpendReadiness>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
