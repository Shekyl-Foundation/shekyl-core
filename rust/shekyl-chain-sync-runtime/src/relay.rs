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

use shekyl_chain_rules::{AtHeight, RuleSet, SectionOf, Tip};
use shekyl_chain_store::store::{ChainStore, StoreError};
use shekyl_levin::{BlockCompleteEntry, NewCompactBlock};
use shekyl_p2p_session::{NoticeKind, NoticePlace};
use shekyl_types::{BlockHash, BlockHeight, ChainCount};

use crate::session::Session;

/// `block_weight` of zero is omitted on the wire. A relay does not claim
/// a weight; the receiver forms the block.
const OMITTED_BLOCK_WEIGHT: u64 = 0;

/// How many blocks the chain whose newest block is `tip` holds: what the
/// wire's `current_blockchain_height` states (2008, 2009). No tip is the
/// empty chain, and the empty chain holds zero blocks, so zero here is the
/// count and never "not read": a store that does not read is the caller's
/// error, and reaches no count.
///
/// The count is the height the next block connects at
/// ([`Tip::connecting_height`], [`ChainCount::from_next_height`]).
pub(crate) fn chain_count(tip: Option<&Tip>) -> ChainCount {
    ChainCount::from_next_height(Tip::connecting_height(tip))
}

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
    let current_blockchain_height = chain_count(snap.tip()?.recorded.as_ref()).to_raw();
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
/// `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). The gate sends it to a peer
/// whose tip window ([`shekyl_chain_rules::tip_covers_section`]) still
/// holds every epoch the section names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relayed {
    /// A block's 2008. Its section names the blocks below it, the newest
    /// its parent.
    Block(BlockHeight),
    /// A bundle's 2015, for the block whose producer drew. Its sizes are
    /// that block's epoch.
    Bundle(BlockHeight),
}

impl Relayed {
    /// Whether a peer that claimed `claimed` blocks is sent this relay,
    /// under `rules`, the rule set in force at the relayed block.
    ///
    /// The peer's claim is the count it last advertised, at the handshake
    /// or a timed sync, so it lags the peer's tip. The gate asks what the
    /// cap needs: that the peer's tip window still holds every epoch the
    /// section names. A peer behind inside that window is sent the relay,
    /// so blocks mined in a row reach it. A peer whose window has not
    /// opened the section's newest epoch, or has dropped an older epoch
    /// the section still names, is not: its cap has no sizes for that
    /// epoch, and the relay would close the session. Its own header sync,
    /// or the next timed sync, catches it up. A peer with no claim, or a
    /// claim of no blocks, is sent nothing. A peer that overstates its
    /// count loses only its own relays, closing on them without penalty.
    pub(crate) fn reaches(self, claimed: Option<ChainCount>, rules: &RuleSet) -> bool {
        let Some(tip) = claimed.and_then(ChainCount::tip) else {
            return false;
        };
        let section = match self {
            Self::Block(height) => SectionOf::Block(height),
            Self::Bundle(height) => SectionOf::Bundle(height),
        };
        shekyl_chain_rules::tip_covers_section(tip, section, rules)
    }
}

/// Hand the notice that carries `relayed` to every established session
/// but `from` that the gate lets it reach ([`Relayed::reaches`] over the
/// session's `claimed` count, under `rules`), in one of the session's
/// places for the command, through `send`. With no `from` it goes to
/// every such session. The returned sessions are the ones it was handed
/// to, each with what `send` returned for it: a 2015's key. A session that
/// holds no place for it is absent from that list and stays open: two
/// announcements of the command are on their way to it already, and it
/// learns of this block from its other peers or from this node's next
/// claim. The place comes back when the notice's last cell is cut, or at
/// once marked "not taken" when the notice is over the session's cap in
/// force; the owner hears which.
pub(crate) fn fan_out<'a, C: NoticeKind, T>(
    sessions: impl IntoIterator<Item = (&'a Session, &'a mut Vec<NoticePlace<C>>)>,
    from: Option<Session>,
    relayed: Relayed,
    rules: &RuleSet,
    claimed: impl Fn(Session) -> Option<ChainCount>,
    mut send: impl FnMut(NoticePlace<C>) -> T,
) -> Vec<(Session, T)> {
    let mut sent = Vec::new();
    for (session, places) in sessions {
        if Some(*session) == from || !relayed.reaches(claimed(*session), rules) {
            continue;
        }
        if let Some(place) = places.pop() {
            sent.push((*session, send(place)));
        }
    }
    sent
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
