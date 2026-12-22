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

use std::time::Duration;

use shekyl_archival_retention::section_bytes::{
    bundle_byte_bound, section_byte_bound, DrawableSizes, SectionBytes,
};
use shekyl_archival_retention::BundleRef;
use shekyl_chain_ingest::ChainRules;
use shekyl_chain_rules::AtHeight;
use shekyl_chain_rules::{
    branch_span_section_sizes, span_section_sizes, tip_section_sizes, BranchSizesFault, ChainView,
    ClaimRefused, ClaimedJoins, DrawableMemo, IncludingBlocks, InvalidBlock, RuleSet, ViewRead,
};
use shekyl_chain_store::store::{
    AltCannot, AltChain, ChainStore, ReadSnapshot, SnapshotView, StoreCannot, StoreError,
};
use shekyl_chain_sync::SpanOn;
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

/// Why a body request's answer cap did not read, so the request was not
/// sent (`ARCHIVAL_SETTLEMENT_WRITER.md` §18.5).
#[derive(Debug)]
pub(crate) enum CapNotRead {
    /// The store did not open a read.
    Open(StoreError),
    /// The local chain's sizes did not read.
    LocalChain(CapsFault<StoreError>),
    /// The branch's claims did not read back from the store, or a branch
    /// block claims what no valid block claims.
    Claims(BranchClaimsFault),
    /// The branch span's sizes did not read from its fork.
    BranchSizes(CapsFault<StoreError>),
}

impl std::fmt::Display for CapNotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open(err) => write!(f, "the store did not open a read: {err}"),
            Self::LocalChain(fault) => write!(f, "the local chain's sizes did not read: {fault:?}"),
            Self::Claims(BranchClaimsFault::Refused { block, why }) => write!(
                f,
                "branch block {block} claims what no valid block claims: {why}"
            ),
            Self::Claims(fault) => write!(f, "the branch's claims did not read: {fault:?}"),
            Self::BranchSizes(fault) => {
                write!(
                    f,
                    "the branch's sizes did not read from its fork: {fault:?}"
                )
            }
        }
    }
}

/// What the model is told about a body request whose cap did not read.
/// One value: the command arm matches it, and nothing else decides whether
/// the request is sent, whether its deadline is armed, or whether the
/// stall keeps the fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CapDisposition {
    /// This node's store did not read. Body planning stops. Not a stall.
    Store,
    /// The branch does not support a cap. The span waits until the branch
    /// or the chain moves, and the stall names that fork.
    Branch,
    /// A block on the branch is invalid. The model refuses it as it refuses
    /// a promotion.
    Refused {
        /// The block.
        block: BlockHash,
        /// The consensus refusal its claim is.
        verdict: InvalidBlock,
    },
}

impl CapNotRead {
    /// The model's cause. A recorded read that failed is the store's, on a
    /// branch span as on the local chain: planning stops, and the branch is
    /// not stalled on a fault the next peer would meet the same way. A
    /// branch whose alt chain is not linked, whose claims stop short, or
    /// whose `P(f) + J` passes the bondable maximum is the branch's.
    pub(crate) fn disposition(&self) -> CapDisposition {
        match self {
            Self::Claims(BranchClaimsFault::Refused { block, why }) => CapDisposition::Refused {
                block: *block,
                verdict: why.verdict(),
            },
            // `Unlinked` is the chain the span named, not a store that
            // failed to answer. It precedes the store arm, which is every
            // other failure to read: the open, the local chain, a recorded
            // epoch, the state after the fork, and a store error that is
            // not an unlinked alt chain.
            Self::Claims(BranchClaimsFault::Store(StoreError::Cannot(StoreCannot::Alt(
                AltCannot::Unlinked { .. },
            )))) => CapDisposition::Branch,
            Self::Open(_)
            | Self::LocalChain(_)
            | Self::BranchSizes(
                CapsFault::Read(_) | CapsFault::Branch(BranchSizesFault::Read(_)),
            )
            | Self::Claims(BranchClaimsFault::Store(_)) => CapDisposition::Store,
            Self::Claims(_) | Self::BranchSizes(_) => CapDisposition::Branch,
        }
    }
}

/// The cap of the answer to a body request over `on`, or why it did not
/// read. Nothing is sent for an error: a span on a branch below the local
/// tip is capped from the branch's claims (§18.4).
pub(crate) fn read_bodies_cap(
    store: &ChainStore,
    rules: &ChainRules,
    memo: &mut DrawableMemo,
    on: SpanOn,
) -> Result<u64, CapNotRead> {
    let blocks = on.blocks();
    let rule_set = rules.in_force(blocks.last());
    let snap = store.begin_read().map_err(CapNotRead::Open)?;
    let view = SnapshotView::new(&snap);
    match on {
        SpanOn::LocalChain { .. } => {
            bodies_answer_cap(&view, blocks, &rule_set, memo).map_err(CapNotRead::LocalChain)
        }
        SpanOn::Branch { fork, held, .. } => {
            let claims = branch_claims(&snap, fork, held).map_err(CapNotRead::Claims)?;
            branch_bodies_answer_cap(&view, fork, &claims, blocks, &rule_set, memo)
                .map_err(CapNotRead::BranchSizes)
        }
    }
}

/// What a stall is put down to (CS-5 F5): the branch whose span's cap does
/// not read, named by its fork and the fault, or no session's chain
/// covering what is still wanted. `fault` is the fault of that fork, or
/// none when the model has marked a fork this runtime did not read.
/// `clock` is how far behind this node's clock appears to be: while it
/// does, newer blocks are refused whoever serves them, so the stall is not
/// put down to the peers.
pub(crate) fn stall_cause(
    uncapped: Option<BlockHeight>,
    fault: Option<&CapNotRead>,
    clock: Option<Duration>,
) -> String {
    match (uncapped, fault) {
        (Some(fork), Some(fault)) => format!(
            "the body cap of the branch leaving the chain at {} does not read: {fault}",
            fork.to_raw()
        ),
        (Some(fork), None) => format!(
            "the body cap of the branch leaving the chain at {} does not read",
            fork.to_raw()
        ),
        (None, _) if clock.is_some() => {
            "this computer's clock appears to be behind, so newer blocks are refused".to_owned()
        }
        (None, _) => "no session's chain serves what the node still needs".to_owned(),
    }
}

#[cfg(test)]
#[path = "caps_tests.rs"]
mod tests;
