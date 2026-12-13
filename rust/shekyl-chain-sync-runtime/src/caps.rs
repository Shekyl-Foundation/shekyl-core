// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The caps this node's readers apply to the commands that carry a bundle
//! section, read from chain state (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5,
//! `SO-D12u`).
//!
//! The rules say which epochs a section can name and how large they are
//! ([`tip_section_sizes`], [`span_section_sizes`]); the retention crate
//! bounds a section's bytes at those sizes ([`section_byte_bound`],
//! [`bundle_byte_bound`]); the framing crate adds each command's encoding
//! ([`shekyl_levin::TipCaps::at`], [`response_bodies_cap`]). This module is
//! where the three meet. The bound's type lives in `shekyl-types`, so the
//! framing crate never takes the retention stack, and every cap built on
//! it is infallible (§18.3).
//!
//! A read that fails is an error, never a cap: a cap from a guessed size
//! either closes every honest peer or admits what the bound refuses. A
//! caller that cannot read a cap does not send the request it would cap.

use shekyl_archival_retention::section_bytes::{
    bundle_byte_bound, section_byte_bound, DrawableSizes, SectionBytes,
};
use shekyl_archival_retention::BundleRef;
use shekyl_chain_ingest::ChainRules;
use shekyl_chain_rules::AtHeight;
use shekyl_chain_rules::{
    branch_span_section_sizes, span_section_sizes, tip_section_sizes, BranchSizesFault, ChainView,
    ClaimRefused, ClaimedJoins, DrawableMemo, IncludingBlocks, RuleSet, ViewRead,
};
use shekyl_chain_store::store::{AltChain, ChainStore, ReadSnapshot, SnapshotView, StoreError};
use shekyl_levin::CoreSyncData;
use shekyl_levin::{response_bodies_cap, ResponseBundleBodiesSize, TipCaps};
use shekyl_p2p_session::AdvertisedTip;
use shekyl_types::archival::MAX_SECTION_REFERENCES;
use shekyl_types::BlockHash;
use shekyl_types::{BlockCount, BlockHeight, ChainCount};
use shekyl_wire::Transaction;

/// Why a cap could not be read.
#[derive(Debug)]
pub enum CapsFault<F> {
    /// The sizes could not be read from the chain.
    Read(ViewRead<F>),
    /// A branch span's sizes could not be estimated from its fork
    /// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.4).
    Branch(BranchSizesFault<F>),
}

impl<F> From<BranchSizesFault<F>> for CapsFault<F> {
    fn from(fault: BranchSizesFault<F>) -> Self {
        Self::Branch(fault)
    }
}

impl<F> From<ViewRead<F>> for CapsFault<F> {
    fn from(read: ViewRead<F>) -> Self {
        Self::Read(read)
    }
}

/// A section's bound and one bundle's, at `sizes`.
fn bounds(sizes: DrawableSizes, rule_set: &RuleSet) -> (SectionBytes, SectionBytes) {
    let seb = rule_set.settlement_schedule().blocks();
    (
        section_byte_bound(sizes, seb),
        bundle_byte_bound(sizes, seb),
    )
}

/// The tip caps at `tip`, this node's recorded tip, or at no tip.
///
/// The sizes are the largest over every epoch a block within the reorg cap
/// below the tip's successor can name (`tip_section_sizes`): a block a
/// peer relays a little late, or a competing block, is covered. With no
/// recorded tip no epoch holds a drawable pair, and the sizes are zero.
///
/// # Errors
///
/// [`CapsFault`]: the sizes did not read, or the caps do not fit `u64`.
pub fn tip_caps<'id, V: ChainView<'id>>(
    view: &V,
    tip: Option<BlockHeight>,
    rule_set: &RuleSet,
    memo: &mut DrawableMemo,
) -> Result<TipCaps, CapsFault<V::Fault>> {
    let sizes = match tip {
        Some(tip) => tip_section_sizes(view, tip, rule_set, memo)?,
        None => DrawableSizes::ZERO,
    };
    let (section, bundle) = bounds(sizes, rule_set);
    Ok(TipCaps::at(section, bundle))
}

/// The cap of the answer to a body request for the blocks `first..=last`
/// of this node's chain (2014).
///
/// # Errors
///
/// [`CapsFault`]: the sizes did not read, or the cap does not fit `u64`.
pub fn bodies_answer_cap<'id, V: ChainView<'id>>(
    view: &V,
    blocks: IncludingBlocks,
    rule_set: &RuleSet,
    memo: &mut DrawableMemo,
) -> Result<u64, CapsFault<V::Fault>> {
    let sizes = span_section_sizes(view, blocks, rule_set, memo)?;
    let (section, _) = bounds(sizes, rule_set);
    Ok(response_bodies_cap(section))
}

/// The cap of the answer to a body request for the blocks of a branch that
/// leaves this node's chain at `fork` (2014). `claims[i]` is the joins the
/// branch block at `fork + 1 + i` claims ([`branch_claims`]).
///
/// # Errors
///
/// [`CapsFault`]: the branch's sizes could not be estimated, or the cap
/// does not fit `u64`.
pub fn branch_bodies_answer_cap<'id, V: ChainView<'id>>(
    view: &V,
    fork: BlockHeight,
    claims: &[ClaimedJoins],
    blocks: IncludingBlocks,
    rule_set: &RuleSet,
    memo: &mut DrawableMemo,
) -> Result<u64, CapsFault<V::Fault>> {
    let sizes = branch_span_section_sizes(view, fork, claims, blocks, rule_set, memo)?;
    let (section, _) = bounds(sizes, rule_set);
    Ok(response_bodies_cap(section))
}

/// Why a branch's claims could not be read back from the store.
#[derive(Debug)]
pub enum BranchClaimsFault {
    /// The store did not read, or does not link `held` to a recorded
    /// block ([`AltChain::build`]).
    Store(StoreError),
    /// The branch the store holds under `held` leaves the chain at
    /// `stored`, not at the fork the span names.
    Fork {
        /// The fork the span names.
        named: BlockHeight,
        /// The fork the stored branch leaves at.
        stored: BlockHeight,
    },
    /// A branch block is stored without its bodies.
    NoBodies(BlockHash),
    /// A branch block claims what no valid block claims
    /// ([`ClaimedJoins::of_block`]). Its body is bound to its header, so
    /// the block itself is invalid.
    Refused {
        /// The block.
        block: BlockHash,
        /// The fact it breaks.
        why: ClaimRefused,
    },
}

/// The joins each branch block from the fork's child through `held`
/// claims, lowest first: the `claims` [`branch_bodies_answer_cap`] takes.
/// The rules and the store share no code, so the two meet here
/// (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.4). No block held is no claims.
///
/// # Errors
///
/// [`BranchClaimsFault`]: the store did not read, the branch it holds
/// leaves at another fork, a block's bodies are not stored, or a block
/// claims what no valid block claims.
pub fn branch_claims(
    snap: &ReadSnapshot<'_>,
    fork: BlockHeight,
    held: Option<BlockHash>,
) -> Result<Vec<ClaimedJoins>, BranchClaimsFault> {
    let Some(held) = held else {
        return Ok(Vec::new());
    };
    let chain = AltChain::build(snap, &held).map_err(BranchClaimsFault::Store)?;
    let stored = chain.root().height;
    if stored != fork {
        return Err(BranchClaimsFault::Fork {
            named: fork,
            stored,
        });
    }
    chain
        .entries()
        .iter()
        .map(|entry| {
            let bodies = snap
                .alt_block_bodies(&entry.id)
                .map_err(BranchClaimsFault::Store)?
                .ok_or(BranchClaimsFault::NoBodies(entry.id))?;
            block_claim(entry.id, bodies.transactions())
        })
        .collect()
}

/// What branch block `block`, listing `transactions`, claims; a block that
/// claims what no valid block claims is [`BranchClaimsFault::Refused`],
/// never an empty or a partial claim.
fn block_claim(
    block: BlockHash,
    transactions: &[Transaction],
) -> Result<ClaimedJoins, BranchClaimsFault> {
    ClaimedJoins::of_block(transactions).map_err(|why| BranchClaimsFault::Refused { block, why })
}

/// The references one 2016 names: at most [`MAX_SECTION_REFERENCES`], the
/// most one section holds, since a 2016 asks for the bodies of one block's
/// section (the 2016 codec refuses more, `MAX_BUNDLE_BODY_REQUEST_COUNT`).
#[derive(Clone, Debug)]
pub struct AskedBundles(Vec<BundleRef>);

/// A 2016 naming more references than one section holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooManyBundles {
    /// The references offered.
    pub count: usize,
}

impl std::fmt::Display for TooManyBundles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} bundle references are more than one section holds ({MAX_SECTION_REFERENCES})",
            self.count
        )
    }
}

impl std::error::Error for TooManyBundles {}

impl AskedBundles {
    /// `references`, at most [`MAX_SECTION_REFERENCES`].
    ///
    /// # Errors
    ///
    /// [`TooManyBundles`] past it.
    pub fn new(references: Vec<BundleRef>) -> Result<Self, TooManyBundles> {
        if references.len() > MAX_SECTION_REFERENCES {
            return Err(TooManyBundles {
                count: references.len(),
            });
        }
        Ok(Self(references))
    }

    /// The references, in the order asked.
    #[must_use]
    pub fn references(&self) -> &[BundleRef] {
        &self.0
    }

    /// The references, in the order asked, as a list.
    #[must_use]
    pub fn into_references(self) -> Vec<BundleRef> {
        self.0
    }
}

/// The cap of the answer to a bundle body request for `asked` (2017): the
/// answer carrying every body they fix, which every legal answer is at
/// most, since it carries a subset in request order. At most
/// [`MAX_SECTION_REFERENCES`] bodies of at most `BundleRef::MAX_BODY_LEN`
/// each, which the assertion below holds inside `u64`.
#[must_use]
pub fn bundle_bodies_answer_cap(asked: &AskedBundles) -> u64 {
    let size = asked
        .references()
        .iter()
        .fold(ResponseBundleBodiesSize::EMPTY, |size, reference| {
            size.with(reference.body_len())
        })
        .encoded_len();
    u64::try_from(size).expect(
        "a 2016's answer is at most MAX_SECTION_REFERENCES bodies of BundleRef::MAX_BODY_LEN (the const assertion)",
    )
}

// The answer to the largest 2016, every body at the longest a reference
// fixes, fits `u64`.
const _: () = {
    let mut size = ResponseBundleBodiesSize::EMPTY;
    let mut asked = 0;
    while asked < MAX_SECTION_REFERENCES {
        size = size.with(BundleRef::MAX_BODY_LEN);
        asked += 1;
    }
    assert!(size.encoded_len() <= u64::MAX as u128);
};

/// Why the advertised tip did not read.
#[derive(Debug)]
pub enum AdvertisedFault {
    /// The snapshot, its tip or the tip's row did not read.
    Store(StoreError),
    /// The tip's section caps did not read.
    Caps(CapsFault<StoreError>),
}

impl From<StoreError> for AdvertisedFault {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The tip this node advertises and the caps its readers apply to the
/// tip-capped commands (2008, 2015), from one snapshot of `store`.
///
/// The caps are those of every section a block relayed at this tip can
/// carry ([`tip_caps`]), under the rules of the block after the tip. The
/// daemon's node and the harness node both publish this, so a harness
/// session holds the daemon's caps.
///
/// # Errors
///
/// [`AdvertisedFault`]: the snapshot or the caps did not read.
pub fn advertised_tip(
    store: &ChainStore,
    rules: &ChainRules,
    memo: &mut DrawableMemo,
) -> Result<AdvertisedTip, AdvertisedFault> {
    let snap = store.begin_read()?;
    let recorded = snap.tip()?.recorded;
    let view = SnapshotView::new(&snap);
    let next = recorded.map_or(BlockHeight::ZERO, |tip| {
        tip.height.saturating_add(BlockCount::ONE)
    });
    let caps = tip_caps(
        &view,
        recorded.map(|tip| tip.height),
        &rules.in_force(next),
        memo,
    )
    .map_err(AdvertisedFault::Caps)?;
    let sync = match recorded {
        None => CoreSyncData {
            current_height: 0,
            cumulative_difficulty: 0,
            cumulative_difficulty_top64: 0,
            top_id: [0; 32],
        },
        Some(tip) => {
            let AtHeight::Recorded(info) = snap.block_info(tip.height)? else {
                unreachable!("the recorded tip has its row");
            };
            let wide = info.cumulative_difficulty.to_raw();
            CoreSyncData {
                current_height: ChainCount::with_tip(tip.height)
                    .expect("a recorded tip has a successor count")
                    .to_raw(),
                cumulative_difficulty: u64::try_from(wide & u128::from(u64::MAX))
                    .expect("masked to the low 64 bits"),
                cumulative_difficulty_top64: u64::try_from(wide >> 64)
                    .expect("a u128 shifted by 64 fits"),
                top_id: tip.hash.to_bytes(),
            }
        }
    };
    Ok(AdvertisedTip { sync, caps })
}

#[cfg(test)]
#[path = "caps_tests.rs"]
mod tests;
