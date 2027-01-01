// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The block a proof round is anchored to (`STAKE_LIFECYCLE.md` §5.4 `D4`).
//!
//! A round asks its reference of the owner when it starts, in place of the
//! `block_hash_at` closure each builder took (`OW-R5` package 6). The rule
//! that names the block is the round's:
//!
//! - a post, first signed or signed again, is anchored at the canonical
//!   reference for the daemon-claimed tip (BD-Q3 Rule 1), so its first send
//!   carries the full proof lifetime;
//! - a claim, a drain or a release is anchored by the two-sided gate over
//!   the daemon-claimed tip and the tree's ingested tip, as a transfer's
//!   spend is.
//!
//! Either way the tree must have reached the block and the ledger must hold
//! its hash. A round with no reference now fails (`K2`), and the next tick
//! that owes it starts again: every refusal here lifts with blocks.

use shekyl_rpc_client::Rpc;

use super::super::bond_assembly::BondAssemblyError;
use super::super::bond_orchestrator::{anchored_reference_block, reference_block_at};
use super::super::bond_plan::canonical_reference;
use super::super::curve_tree_actor::CurveTreeHandle;
use super::super::ledger_owner::LedgerHandle;
use super::super::pscan::block_source::{daemon_claimed_tip, BlockSourceError};
use super::super::stake_lifecycle::ReferenceBlock;

/// Which rule names a round's reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReferenceRule {
    /// A post: the canonical reference for the daemon-claimed tip
    /// ([`canonical_reference`]).
    Canonical,
    /// A claim, a drain or a release: the two-sided gate
    /// ([`anchored_reference_block`]).
    TwoSided,
}

/// Why a round has no reference now.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NoReference {
    /// The node gave no synchronized tip.
    #[error("the node's tip: {0}")]
    Tip(#[from] BlockSourceError),
    /// The tree or the ledger has not reached a reference for that tip.
    #[error(transparent)]
    Anchor(#[from] BondAssemblyError),
    /// The ledger owner has stopped: the wallet is closing.
    #[error("the ledger owner has stopped")]
    LedgerStopped,
}

/// The reference block `rule` names now.
pub(crate) async fn round_reference<R: Rpc>(
    rpc: &R,
    tree: &CurveTreeHandle,
    ledger: &LedgerHandle,
    rule: ReferenceRule,
) -> Result<ReferenceBlock, NoReference> {
    let tip = daemon_claimed_tip(rpc).await?;
    let snapshot = ledger
        .snapshot()
        .await
        .map_err(|_stopped| NoReference::LedgerStopped)?;
    let hash_at = |height| snapshot.block_hash_at(height);
    let (block, _depth) = match rule {
        ReferenceRule::Canonical => {
            let height = canonical_reference(tip).ok_or(BondAssemblyError::ReferenceResyncing {
                detail: "chain too short to anchor a reference",
            })?;
            reference_block_at(tree, height, hash_at).await?
        }
        ReferenceRule::TwoSided => anchored_reference_block(tree, tip.tip(), hash_at).await?,
    };
    Ok(ReferenceBlock {
        height: block.height,
        hash: block.block_hash.to_bytes(),
    })
}
