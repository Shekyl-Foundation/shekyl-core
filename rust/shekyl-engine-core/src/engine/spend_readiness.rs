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

use super::curve_tree_actor::CurveTreeHandleError;

/// `(gindex, O)` per output the tree can assemble a path for now.
pub(crate) type SpendReadySet = std::collections::BTreeSet<(Gindex, OneTimePubkey)>;

/// What the curve tree could not serve a spend, when it refuses one that
/// read its readiness before the tree moved: the state
/// [`SpendReadiness::serves`] leaves out of a selection, met by the tree's
/// own refusal. Each spend path reports it as still syncing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unserved {
    /// One input the tree cannot serve yet: not registered under its key,
    /// or registered and not resolved to a drained position.
    Input(Gindex),
    /// The spend's reference block is below the snapshot ring's oldest row:
    /// an ingest ran the tree ahead of the ledger. No input can be served at
    /// that reference until the ledger catches up and moves it.
    Reference,
}

/// The [`Unserved`] state `err` reports, or `None` for every other failure.
pub(crate) fn unserved(err: &CurveTreeHandleError) -> Option<Unserved> {
    match err {
        CurveTreeHandleError::Client(
            ClientError::OutputNotRegistered { gindex, .. }
            | ClientError::OutputNotDrained { gindex, .. },
        ) => Some(Unserved::Input(*gindex)),
        CurveTreeHandleError::Client(ClientError::ReferenceBelowSnapshotRing { .. }) => {
            Some(Unserved::Reference)
        }
        // A ring with no row at a height it should hold is a hole, which no
        // amount of syncing writes: a fault, as `None` reports it.
        _ => None,
    }
}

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
    /// [`ClientError::OwnedPositionDrift`]: a resolved position names an
    /// output no longer registered; [`ClientError::Store`] when the ring
    /// cannot be read.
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
/// What is published never claims more than the tree serves. Every handler
/// that can change it publishes the whole readiness it leaves, on success
/// and on failure alike: an ingested block, a rollback, an in-place rebuild
/// and an offer's sweep. One read ([`SpendReadiness::read`]), so the anchor
/// span and the ready set are one state. A client that cannot read its
/// readiness, such as one a failed rollback poisoned, publishes `None`. The
/// handle publishes the client's readiness at spawn, which is the load
/// step's (`ownership::load_ownership`), and the refresh publishes again
/// once its ingest is done. `None`, and a stopped actor, means nothing is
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
