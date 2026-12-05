// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a spend can be served now, and the copy of it the balance reads
//! (`CA-7`).
//!
//! A spendable output is spendable *now* only when the wallet's curve tree
//! can serve its membership path: the tree's snapshot ring still holds the
//! spend's reference block, and the tree holds the output registered and
//! resolved. The send's selection and the balance decide this by one
//! predicate, [`SpendReadiness::serves`], so the money the balance shows as
//! spendable is the money a send can select, and the rest shows as still
//! syncing.
//!
//! The selection reads the readiness from the curve-tree actor for each
//! build. The balance reads the [`PublishedReadiness`] without a round-trip,
//! and the actor keeps it honest: see that type.

use std::sync::{Arc, PoisonError, RwLock};

use shekyl_curve_tree::{BlockHeight, ClientError, CurveTreeClient, Gindex, OneTimePubkey};
use shekyl_engine_state::{SpendHorizon, TransferDetails};

/// `(gindex, O)` per output the tree can assemble a path for now.
pub(crate) type SpendReadySet = std::collections::BTreeSet<(Gindex, OneTimePubkey)>;

/// The reference heights the tree can anchor a spend at, and every output it
/// can assemble a path for, read from one client in one handler so the two
/// describe one state.
#[derive(Debug, Default)]
pub(crate) struct SpendReadiness {
    /// The heights the tree's snapshot ring holds
    /// ([`CurveTreeClient::snapshot_span`]): from its oldest kept row to the
    /// ingested tip, `SEGMENT_FREEZE_REORG_MARGIN_BLOCKS` deep once the tree
    /// is that tall. A spend's paths are assembled only at a reference in it.
    /// `None` when the ring is empty, as in a fresh tree.
    pub(crate) anchors: Option<(BlockHeight, BlockHeight)>,
    /// Every output registered under its key and resolved to a drained
    /// position ([`CurveTreeClient::spend_ready`]).
    pub(crate) ready: Arc<SpendReadySet>,
}

impl SpendReadiness {
    /// Read `client`'s readiness.
    ///
    /// # Errors
    ///
    /// [`ClientError::Poisoned`]: the registry may not match the store;
    /// [`ClientError::Store`] when the ring cannot be read.
    pub(crate) fn read(client: &CurveTreeClient) -> Result<Self, ClientError> {
        Ok(Self {
            anchors: client.snapshot_span()?,
            ready: Arc::new(client.spend_ready()?),
        })
    }

    /// Whether the tree can anchor a spend at `height`: its ring holds it.
    pub(crate) fn covers(&self, height: BlockHeight) -> bool {
        self.anchors
            .is_some_and(|(oldest, tip)| oldest <= height && height <= tip)
    }

    /// Whether a spend at `horizon` can be served `td`'s path: the tree can
    /// anchor at the horizon's reference block, and it holds the output.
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
/// that can take readiness away publishes the readiness it leaves inside the
/// same actor handler, on success and on failure alike: a rollback, an
/// in-place rebuild and an offer's sweep publish it whole; an ingested block,
/// which only adds outputs but moves the ring past its oldest height,
/// publishes the ring's span with the outputs already published
/// ([`Self::publish_after_ingest`]). A client that cannot read its
/// readiness, such as one a failed rollback poisoned, publishes `None`. A
/// registration only adds and leaves the copy as it was; the refresh
/// publishes the whole readiness once its ingest is done. `None` before the
/// first publication, and once the actor has stopped, means nothing is
/// ready.
#[derive(Clone, Default)]
pub(crate) struct PublishedReadiness(Arc<RwLock<Option<Arc<SpendReadiness>>>>);

impl PublishedReadiness {
    /// Replace the published readiness.
    pub(crate) fn publish(&self, readiness: Option<Arc<SpendReadiness>>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = readiness;
    }

    /// Publish the ring's span after an ingested block, with the outputs
    /// already published. A block only adds to the ready set, but its ring
    /// row evicts the oldest in the same step, which can take a published
    /// reference away. Nothing published stays nothing; a ring that cannot
    /// be read publishes `None`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Store`] when the ring cannot be read.
    pub(crate) fn publish_after_ingest(&self, client: &CurveTreeClient) -> Result<(), ClientError> {
        let Some(before) = self.read() else {
            return Ok(());
        };
        let after = client.snapshot_span().map(|anchors| {
            Arc::new(SpendReadiness {
                anchors,
                ready: Arc::clone(&before.ready),
            })
        });
        self.publish(after.as_ref().ok().cloned());
        after.map(drop)
    }

    /// The readiness last published.
    pub(crate) fn read(&self) -> Option<Arc<SpendReadiness>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
