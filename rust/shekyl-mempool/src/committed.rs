// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the connector committed, and what the pool keeps of it
//! (`POOL_OWNER_ROUND.md` §5i, `RV-Q3`).
//!
//! The connector holds every block it connects when its write commits. It
//! tells the pool's owner, through the node's door, before it publishes the
//! new tip: the blocks a write connected on top of the tip, each with its
//! parent and the key images its transactions spend; or that the tip left
//! its chain (a pop or a switch). Nothing here is read off the chain.
//!
//! The pool keeps those blocks as a [`Committed`] ledger, from the tip of its
//! last finished reconcile. When every block from that tip to the one a
//! reconcile judges at was told, and every entry admitted since was admitted
//! at a tip on that path, the chain only grew under every held entry. A
//! spend whose pass [stands on the extension][stands_on_extension]
//! then needs the door only if a block on the way spent one of its key
//! images: mined, or a double spend, the door tells which. Every other such
//! spend is admitted again with no chain read. The ledger hands the
//! reconcile that one lookup as an [`Extension`]; anything else, the
//! reconcile judges at the door as it always did.
//!
//! The mined transactions are not kept: a block that mines a spend spends
//! its key images, so the lookup sends it to the door, which finds it on
//! the chain.
//!
//! [stands_on_extension]: shekyl_chain_rules::StatelessPass::stands_on_extension

use std::collections::{HashSet, VecDeque};

use shekyl_chain_rules::{Tip, ValidatedBlock, REFERENCE_BLOCK_MAX_AGE, REFERENCE_BLOCK_MIN_AGE};
use shekyl_types::{BlockHash, BlockHeight, KeyImage};

use crate::pool::key_images_of;

/// One block a committed write connected on top of the tip.
#[derive(Clone, Debug)]
pub struct CommittedBlock {
    at: Tip,
    parent: BlockHash,
    spent: Vec<KeyImage>,
}

impl CommittedBlock {
    /// `block`, connected at `height`, and every key image its listed
    /// transactions spend, whatever their class (a bond post's funding and
    /// an emission's fee inputs spend key images too). The miner
    /// transaction spends none.
    #[must_use]
    pub fn of(height: BlockHeight, block: &ValidatedBlock) -> Self {
        Self {
            at: Tip {
                height,
                hash: block.hash(),
            },
            parent: block.header().previous,
            spent: block
                .transactions()
                .iter()
                .flat_map(|(_, tx)| key_images_of(tx))
                .collect(),
        }
    }
}

#[cfg(any(test, feature = "owner-test-seams"))]
impl CommittedBlock {
    /// The block at `at` on top of `parent`, listing `listed`: what the
    /// connector tells of it, for the tests that drive a
    /// [`Pool`](crate::Pool) without one. Its key images are taken as
    /// [`Self::of`] takes them. Test builds only.
    #[must_use]
    pub fn listing(at: Tip, parent: BlockHash, listed: &[shekyl_wire::Transaction]) -> Self {
        Self {
            at,
            parent,
            spent: listed.iter().flat_map(key_images_of).collect(),
        }
    }
}

/// What one committed write did to the tip.
#[derive(Clone, Debug)]
pub enum TipChange {
    /// Blocks connected on top of the tip, in chain order.
    Extended(Vec<CommittedBlock>),
    /// The tip left its chain: blocks were popped, or a switch replaced
    /// them. The pool's last judgement may stand on blocks no longer on the
    /// chain, so its next reconcile judges every entry at the door, and the
    /// tip it was judged at is forgotten ([`crate::Pool::note_committed`]).
    Rewound,
}

/// How many blocks the ledger holds: CEN-I11's window's span. A spend
/// judged at a tip references a block at least [`REFERENCE_BLOCK_MIN_AGE`]
/// below the height connecting there; once the chain has grown past the
/// span, that block is below the window at the new tip, and no spend judged
/// at the ledger's base stands. Past it the ledger forgets its base.
const LEDGER_REACH: u64 = REFERENCE_BLOCK_MAX_AGE.to_raw() - REFERENCE_BLOCK_MIN_AGE.to_raw();

/// Whether a ledger list of `len` has outgrown [`LEDGER_REACH`].
fn beyond_reach(len: usize) -> bool {
    u64::try_from(len).map_or(true, |len| len > LEDGER_REACH)
}

/// The blocks committed since the pool's last finished reconcile, as the
/// connector told them (module docs).
#[derive(Clone, Debug, Default)]
pub(crate) struct Committed {
    /// The tip every entry held then was judged at: the last finished
    /// reconcile's. `None` before one, after a rewind, at an empty chain, or
    /// once the ledger has outgrown [`LEDGER_REACH`].
    base: Option<Tip>,
    /// Blocks told since, oldest first, at most [`LEDGER_REACH`].
    blocks: VecDeque<CommittedBlock>,
    /// The tips entries were admitted at since the base, other than the
    /// base: each must be on the path the next reconcile looks up along.
    admitted_at: Vec<Tip>,
}

impl Committed {
    /// What a committed write did.
    pub(crate) fn note(&mut self, change: TipChange) {
        match change {
            TipChange::Extended(blocks) => {
                self.blocks.extend(blocks);
                if beyond_reach(self.blocks.len()) {
                    self.forget();
                }
            }
            TipChange::Rewound => self.forget(),
        }
    }

    /// An entry was admitted at `tip`.
    pub(crate) fn admitted(&mut self, tip: Tip) {
        if self.base == Some(tip) || self.admitted_at.contains(&tip) {
            return;
        }
        self.admitted_at.push(tip);
        if beyond_reach(self.admitted_at.len()) {
            self.forget();
        }
    }

    /// A reconcile judged every entry at `tip`: the new base. Blocks above
    /// it stay, to be looked up along from it.
    pub(crate) fn reconciled(&mut self, tip: Option<Tip>) {
        self.base = tip;
        self.admitted_at.clear();
        match tip {
            Some(base) => self.blocks.retain(|block| block.at.height > base.height),
            None => self.blocks.clear(),
        }
    }

    /// The blocks from the base to `tip`, when every one was told and every
    /// admission since the base was at a tip on the way; else `None`, and
    /// the reconcile judges every entry at the door.
    pub(crate) fn extension_to(&self, tip: Option<Tip>) -> Option<Extension> {
        let (base, tip) = (self.base?, tip?);
        let mut path = Vec::new();
        let mut reached = base;
        for block in self
            .blocks
            .iter()
            .skip_while(|block| block.at.height <= base.height)
        {
            if reached == tip {
                break;
            }
            if block.parent != reached.hash {
                return None;
            }
            path.push(block);
            reached = block.at;
        }
        let on_path = |at: &Tip| path.iter().any(|block| block.at == *at);
        (reached == tip && self.admitted_at.iter().all(on_path)).then(|| Extension {
            spent: path
                .iter()
                .flat_map(|block| block.spent.iter().copied())
                .collect(),
        })
    }

    /// Start again from the next finished reconcile.
    fn forget(&mut self) {
        self.base = None;
        self.blocks.clear();
        self.admitted_at.clear();
    }
}

/// What the blocks between the pool's last judgement and this one did:
/// the key images they spent.
#[derive(Debug)]
pub(crate) struct Extension {
    spent: HashSet<KeyImage>,
}

impl Extension {
    /// Whether a block on the way spent any of `images`.
    pub(crate) fn spent_any(&self, images: &[KeyImage]) -> bool {
        images.iter().any(|image| self.spent.contains(image))
    }
}

#[cfg(test)]
#[path = "committed_tests.rs"]
mod committed_tests;
