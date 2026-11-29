// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The facts a submit's verdict is named from (`DAEMON_SUBMIT_VERDICT.md`
//! §3.2), read by the pool's owner when it takes the offer and again when
//! it applies the door's verdict.
//!
//! **The door decides; the facts only name the cause** (Step 0, ruled
//! 2026-11-23). One door refusal can stand for several wire causes, and the
//! facts at the two readings choose among them in today's precedence. The
//! first reading is the baseline a moved premise is measured against (it
//! replaced the verification certificate). Every fact here is a keyed
//! lookup: nothing that scans runs for a caller who has proved nothing
//! (ruling D), and the second reading needs no more.

use shekyl_chain_rules::{AtHeight, ChainView, HeaderView, Tip};
use shekyl_types::{
    BlockHash, BlockHeight, ChainCount, CurveTreeRoot, KeyImage, PCanonicalId, TxHash,
};

/// Conflict descriptor for one submitted key image.
///
/// `Other` is a different transaction's spend, public or mined; `Embargoed`
/// is a spender this node holds in its stem phase, disclosed to the owner
/// tier only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyImageConflict {
    /// No pool- or chain-level spender for this key image.
    Free,
    /// The spender is the submitted transaction itself (identity, not conflict).
    OwnTx,
    /// A different transaction consumes this key image.
    Other,
    /// A different transaction consumes this key image, and this node holds
    /// it unpublished, in its stem phase. Disclosed to the owner tier only:
    /// a foreign caller is answered as a fresh accept would be, or the
    /// public submit endpoint maps which stem transactions this node holds
    /// (the review of #1102, B2).
    Embargoed,
}

/// Facts about the submitted reference block, present iff the daemon knows
/// the block **by hash** (§3.1 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceFacts {
    /// Height of the reference block on the main chain.
    pub height: BlockHeight,
    /// Curve-tree root at that height.
    pub root: CurveTreeRoot,
    /// The curve tree's depth **at the reference height**, in the consensus
    /// convention (layer count − 1): the operand the door's CEN-I13 compares
    /// the declared depth with (Step 0, point 4).
    pub tree_depth: u8,
}

/// This node's judgment of its own unpublished transaction.
///
/// Duplicated at this boundary so `shekyl-daemon-rpc` does not depend on
/// `shekyl-relay`. The node maps the relay crate's enum onto this one.
/// `None` on [`SubmitFacts::origin_publication`] means the zone holds no
/// origin row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginPublication {
    /// Unpublished, inside the daemon's publication budget.
    Held,
    /// Unpublished at or past the daemon's publication budget.
    HeldOverdue,
}

/// The facts at one reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitFacts {
    /// The submitted txid is in the pool, as far as this reading may see:
    /// every entry for the operator, shown entries for a foreign caller at
    /// the first reading, every entry at the second (the proofs have run).
    pub in_pool: bool,
    /// The submitted txid is in the pool and shown.
    pub in_pool_broadcast: bool,
    /// This node's origin hold for the submitted txid, on the relay task's
    /// clock. `None` when the zone holds no origin row.
    pub origin_publication: Option<OriginPublication>,
    /// `Some(height)` iff the submitted txid is in the main chain,
    /// confirmed at `height` (F40).
    pub in_chain: Option<BlockHeight>,
    /// Conflict descriptor per submitted key image, in submission order.
    pub key_image_conflicts: Vec<KeyImageConflict>,
    /// Reference-block facts, iff the hash is known to the daemon.
    pub reference: Option<ReferenceFacts>,
    /// Whether CEN-M10's rising minimum refuses a fresh submission of this
    /// transaction's weight and fee against the pool as it stands. Read at
    /// the second reading only: a concealed answer applies it, so a foreign
    /// caller resubmitting a held stem transaction gets the verdict another
    /// transaction at its rate would get (Copilot, #1102).
    pub pool_refuses_for_room: Option<bool>,
    /// Whether CEN-M3's relay floor, at the tip as it stands, refuses a
    /// fresh submission of this transaction. Read at the second reading
    /// only, beside [`Self::pool_refuses_for_room`] and for the same
    /// reason: a concealed answer is the fresh answer, and a floor that rose
    /// after the offer was taken refuses a fresh submission.
    pub relay_floor_refuses: Option<bool>,
    /// Chain block **count**, the basis of the reference age window.
    pub chain_height: ChainCount,
    /// An archival bond record exists for the submitted bond post's
    /// `p_canonical_id`. `Some` iff a [`BondProbe`] ran.
    pub bond_record_exists: Option<bool>,
    /// The probed record's bonded total; `Some` iff a [`BondProbe::Release`]
    /// ran and the record exists. The debit arm's moved-balance fact: an
    /// exit rewrites the row with a zero total rather than deleting it.
    pub bond_record_bonded_total: Option<u64>,
    /// §8.7.2 E6: the claim slot is taken, the claimant record gone or a
    /// claimed epoch already claimed. `Some` iff an emission probe ran.
    pub emission_claim_conflict: Option<bool>,
}

/// What the pool as it stands would refuse a fresh submission of these
/// bytes for, read at the second reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshRefusals {
    /// CEN-M10's rising minimum: the pool has no room at this rate.
    pub room: bool,
    /// CEN-M3: the relay floor at the tip.
    pub floor: bool,
}

/// Which archival-bond probe a reading runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BondProbe {
    /// JoinMarket (row BP3): the record must be **absent**.
    Join(PCanonicalId),
    /// Release (§8.7.1.1): the record must be **present**, holding the vin's
    /// whole balance.
    Release(PCanonicalId),
}

impl BondProbe {
    /// The `p_canonical_id` this probe is keyed on.
    #[must_use]
    pub const fn p_canonical_id(&self) -> &PCanonicalId {
        match self {
            Self::Join(id) | Self::Release(id) => id,
        }
    }
}

/// What a reading asks, off the submission's own bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probes {
    /// The submitted txid.
    pub txid: TxHash,
    /// Its key images, in submission order.
    pub key_images: Vec<[u8; 32]>,
    /// Its reference block.
    pub reference_block: BlockHash,
    /// The bond post's probe, for a bond post.
    pub bond: Option<BondProbe>,
    /// The emission's claimant and claimed epochs, for an emission.
    pub emission: Option<(PCanonicalId, Vec<u64>)>,
}

/// The chain could not be read at a reading. The verdict is a fault, never
/// a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactsUnread;

/// The pool, as a reading may see it: keyed lookups only.
pub trait PoolFacts {
    /// Whether the pool holds `txid`, and whether it shows it.
    fn presence(&self, txid: &TxHash) -> Option<bool>;
    /// The entry spending `image`, and whether it is shown.
    fn spender(&self, image: &KeyImage) -> Option<(TxHash, bool)>;
}

/// The chain, as a reading may see it: keyed lookups only.
pub trait ChainFacts {
    /// The chain's tip.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn tip(&self) -> Result<Option<Tip>, FactsUnread>;
    /// The height of the block carrying `txid`.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn tx_height(&self, txid: &TxHash) -> Result<Option<BlockHeight>, FactsUnread>;
    /// Whether the chain has spent `image`.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn has_key_image(&self, image: &KeyImage) -> Result<bool, FactsUnread>;
    /// The height of block `hash`.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, FactsUnread>;
    /// The curve tree's root at `height`.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, FactsUnread>;
    /// The curve tree's depth at `height`.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn depth_at(&self, height: BlockHeight) -> Result<AtHeight<u8>, FactsUnread>;
    /// The bond record of `persona`: its bonded total and claimed epochs.
    ///
    /// # Errors
    ///
    /// [`FactsUnread`].
    fn bond(&self, persona: &PCanonicalId) -> Result<Option<(u64, Vec<u64>)>, FactsUnread>;
}

/// Any chain view answers the keyed questions.
pub struct ViewFacts<'v, V> {
    /// The view.
    pub view: &'v V,
}

impl<'id, V: ChainView<'id>> ViewFacts<'_, V> {
    fn unread<T, E>(result: Result<T, E>) -> Result<T, FactsUnread> {
        result.map_err(|_| FactsUnread)
    }
}

impl<'id, V: ChainView<'id>> ChainFacts for ViewFacts<'_, V> {
    fn tip(&self) -> Result<Option<Tip>, FactsUnread> {
        Self::unread(HeaderView::tip(self.view))
    }
    fn tx_height(&self, _txid: &TxHash) -> Result<Option<BlockHeight>, FactsUnread> {
        // A plain view carries no transaction index; the owner's readings
        // answer this from the snapshot ([`crate::submit::reply`]).
        Ok(None)
    }
    fn has_key_image(&self, image: &KeyImage) -> Result<bool, FactsUnread> {
        Self::unread(ChainView::has_key_image(self.view, image))
    }
    fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, FactsUnread> {
        Self::unread(ChainView::height_of(self.view, hash))
    }
    fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, FactsUnread> {
        Self::unread(ChainView::root_at(self.view, height))
    }
    fn depth_at(&self, height: BlockHeight) -> Result<AtHeight<u8>, FactsUnread> {
        Self::unread(ChainView::depth_at(self.view, height))
    }
    fn bond(&self, persona: &PCanonicalId) -> Result<Option<(u64, Vec<u64>)>, FactsUnread> {
        let record = Self::unread(ChainView::bond_record(self.view, persona))?;
        Ok(record.map(|record| {
            (
                record.bonded_total.to_raw(),
                record
                    .claimed_settlement_epochs
                    .iter()
                    .map(|epoch| epoch.to_raw())
                    .collect(),
            )
        }))
    }
}

/// The class of `image` for the submission `txid`: spent on the chain, it is
/// another's; otherwise the pool's spender and whether it is shown decide.
fn classify(
    chain: &impl ChainFacts,
    pool: &impl PoolFacts,
    txid: &TxHash,
    image: &KeyImage,
) -> Result<KeyImageConflict, FactsUnread> {
    if chain.has_key_image(image)? {
        return Ok(KeyImageConflict::Other);
    }
    let Some((spender, shown)) = pool.spender(image) else {
        return Ok(KeyImageConflict::Free);
    };
    Ok(match (spender == *txid, shown) {
        (true, true) => KeyImageConflict::OwnTx,
        (true, false) => KeyImageConflict::Free,
        (false, true) => KeyImageConflict::Other,
        (false, false) => KeyImageConflict::Embargoed,
    })
}

/// The facts at one reading.
///
/// # Errors
///
/// [`FactsUnread`] when the chain could not be read, or a known reference
/// block has no recorded root or depth.
pub fn gather(
    chain: &impl ChainFacts,
    pool: &impl PoolFacts,
    probes: &Probes,
    origin_publication: Option<OriginPublication>,
    fresh: Option<FreshRefusals>,
) -> Result<SubmitFacts, FactsUnread> {
    let presence = pool.presence(&probes.txid);
    let key_image_conflicts = probes
        .key_images
        .iter()
        .map(|image| classify(chain, pool, &probes.txid, &KeyImage::from_bytes(*image)))
        .collect::<Result<Vec<_>, _>>()?;
    let connecting = Tip::connecting_height(chain.tip()?.as_ref());
    let reference = match chain.height_of(&probes.reference_block)? {
        None => None,
        Some(height) => match (chain.root_at(height)?, chain.depth_at(height)?) {
            (AtHeight::Recorded(root), AtHeight::Recorded(tree_depth)) => Some(ReferenceFacts {
                height,
                root,
                tree_depth,
            }),
            _ => return Err(FactsUnread),
        },
    };
    let mut facts = SubmitFacts {
        in_pool: presence.is_some(),
        in_pool_broadcast: presence == Some(true),
        origin_publication,
        in_chain: chain.tx_height(&probes.txid)?,
        key_image_conflicts,
        reference,
        pool_refuses_for_room: fresh.map(|fresh| fresh.room),
        relay_floor_refuses: fresh.map(|fresh| fresh.floor),
        chain_height: ChainCount::from_raw(connecting.to_raw()),
        bond_record_exists: None,
        bond_record_bonded_total: None,
        emission_claim_conflict: None,
    };
    if let Some(probe) = &probes.bond {
        let record = chain.bond(probe.p_canonical_id())?;
        facts.bond_record_exists = Some(record.is_some());
        if let BondProbe::Release(_) = probe {
            facts.bond_record_bonded_total = record.map(|(total, _)| total);
        }
    }
    if let Some((persona, epochs)) = &probes.emission {
        let record = chain.bond(persona)?;
        facts.emission_claim_conflict = Some(
            record.is_none_or(|(_, claimed)| epochs.iter().any(|epoch| claimed.contains(epoch))),
        );
    }
    Ok(facts)
}
