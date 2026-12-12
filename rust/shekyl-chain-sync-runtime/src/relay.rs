// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A relayed tip as a compact announcement (2008), and the fan-out that
//! relays it and a bundle (2015, [`crate::bundles`]).
//!
//! The block and its bundle references, and no transactions. The owner
//! sends that announcement to every established session but the supplier,
//! and to every established session when no session supplied it. The model
//! has already decided that the block is relayed. A bundle goes by the same
//! fan-out once the queue has admitted it.

use shekyl_chain_rules::AtHeight;
use shekyl_chain_store::store::{ChainStore, StoreError};
use shekyl_levin::{BlockCompleteEntry, NewCompactBlock};
use shekyl_p2p_session::{Encoded, Established};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};

use crate::session::Session;

/// `block_weight` of zero is omitted on the wire. A relay does not claim
/// a weight; the receiver forms the block.
const OMITTED_BLOCK_WEIGHT: u64 = 0;

/// The main chain's block `hash` as one 2008 with its height, or `None`
/// when `hash` is not on main.
pub(crate) fn announcement(
    store: &ChainStore,
    hash: &BlockHash,
) -> Result<Option<(BlockHeight, NewCompactBlock)>, StoreError> {
    let snap = store.begin_read()?;
    let Some(height) = snap.height_of(hash)? else {
        return Ok(None);
    };
    let AtHeight::Recorded(body) = snap.block(height)? else {
        return Ok(None);
    };
    let bundle_references = match snap.bundle_references_at(height)? {
        AtHeight::Recorded(Some(references)) => references.into_inner(),
        _ => Vec::new(),
    };
    let current_blockchain_height = snap
        .tip()?
        .recorded
        .map_or(0, |tip| tip.height.to_raw().saturating_add(1));
    Ok(Some((
        height,
        NewCompactBlock {
            b: BlockCompleteEntry {
                pruned: false,
                block: body.block.serialize(),
                block_weight: OMITTED_BLOCK_WEIGHT,
                txs: Vec::new(),
                bundle_references,
            },
            current_blockchain_height,
        },
    )))
}

/// What a relay carries, by the block it is for (`SO-D12u`,
/// `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). Each session's cap for it is the
/// section bound at the sizes its own tip holds; the gate sends it only to
/// a peer whose claimed tip covers every epoch its section can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relayed {
    /// A block's 2008. Its section names the blocks below it, so a peer
    /// at most one block behind holds them.
    Block(BlockHeight),
    /// A bundle's 2015, for the block whose producer drew. Its sizes are
    /// that block's epoch, so a peer holding the block holds them; one that
    /// does not could not judge the bundle anyway.
    Bundle(BlockHeight),
}

impl Relayed {
    /// Whether a peer that claimed `claimed` blocks is sent this relay. A
    /// peer with no claim yet is not: its tip is unknown, and a relay its
    /// tip cannot cover is over its cap and closes the session. A peer
    /// that overstates its count loses only its own relays, closing on
    /// them without penalty.
    pub(crate) fn reaches(self, claimed: Option<ChainCount>) -> bool {
        let Some(count) = claimed else {
            return false;
        };
        match self {
            Self::Block(height) => height
                .checked_sub_count(BlockCount::ONE)
                .is_none_or(|parent| count.has_block(parent)),
            Self::Bundle(height) => count.has_block(height),
        }
    }
}

/// Send `encoded`, which carries `relayed`, to every established session
/// but `from` that the gate lets it reach ([`Relayed::reaches`] over the
/// session's `claimed` count). With no `from` it goes to every such
/// session. A refused send is the session layer's close, not sync's.
pub(crate) fn fan_out<'a>(
    sessions: impl IntoIterator<Item = (&'a Session, &'a Established)>,
    from: Option<Session>,
    encoded: &Encoded,
    relayed: Relayed,
    claimed: impl Fn(Session) -> Option<ChainCount>,
) {
    for (session, handle) in sessions {
        if Some(*session) != from && relayed.reaches(claimed(*session)) {
            let _sent = handle.send_encoded(encoded);
        }
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
