// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool: the transactions it holds and the key images they spend
//! (DRS-E5 PR-b; `DRS_E5_POOL_ALT_PRUNE.md` §2.2).
//!
//! Every transaction enters through [`Pool::admit`], which runs the door
//! ([`crate::door::judge`]): nothing the chain or the policy refused is
//! held.
//!
//! **The pool is memory only** (Rick, 2026-11-28): the parsed transaction,
//! its record and the key images it spends. A daemon starts with an empty
//! pool. A file would save no work (it held no proof result, so every
//! entry was judged again at start), it was a crash loop for an entry that
//! stops the check, and it was a record on disk of what this node held
//! unpublished. A shown transaction is on every other node, a dropped stem
//! is sent again when its sender's embargo fires, and the wallet offers its
//! own unbroadcast sends again.

use shekyl_network::ChainNetwork;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use shekyl_chain_rules::{
    AdmissionPolicy, AtHeight, ChainView, Fault, HeaderView, InvalidBlock, StatelessPass, Tip,
};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHeight, KeyImage, TxHash, UnixSeconds};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::Input;
use shekyl_wire::Transaction;

use crate::committed::{Committed, Extension, TipChange};
use crate::door::{AtTip, DoorFault, Judged, Kept};
use crate::policy::Limits;
use crate::policy::{AdmissionRank, FeeRate};
use crate::record::{PoolRecord, ReceivedHour};
use crate::view::KeyImages;

/// Step 1 of the door, relative to the pool lock.
///
/// [`Step1::Prepared`] was computed before the lock, so admission does not
/// verify signatures and proofs while it holds the pool. [`Step1::Judge`]
/// runs step 1 under the lock, reusing `prior` when the claim still holds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Step1 {
    /// Judge step 1 here, reusing `prior` when it holds.
    Judge(Option<StatelessPass>),
    /// Step 1 already ran. An error is the refusal, and it is not run again.
    Prepared(Result<StatelessPass, InvalidBlock>),
}

/// How a transaction reached the door — which decides only whether it is
/// public on admission. Crate-private (the review of #1102, S6): only
/// [`Pool::returned`] and [`Pool::supplement`] reach [`Arrival::Carried`],
/// and only the owner's refill carriage reaches [`Arrival::Refill`], so no
/// caller can admit a peer's transaction as public and skip its embargo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arrival {
    /// From a peer or this node's own submit: not public until the relay's
    /// fluff event says so.
    Relayed,
    /// A block carried it: returned from a block a switch popped, or
    /// listed by an alternative block the store holds (CEN-K9). Public,
    /// because the block published it. Held only if the door admits it: the
    /// store holds every such block's bodies for any switch, so the pool's
    /// answer decides relay and templates and nothing else (`block.rs`).
    Carried,
    /// A pool refill this node asked a peer for: public, because the sender
    /// answers from shown entries only. Only the owner's refill carriage
    /// reaches it.
    Refill,
}

impl Arrival {
    /// Whether a transaction arriving so is public on admission.
    const fn is_public(self) -> bool {
        matches!(self, Self::Carried | Self::Refill)
    }
}

/// Which of this node's transactions a caller may know. The door decides,
/// never the caller (RV-5): a peer or a foreign caller knows what this node
/// shows; the operator, and the node's own reads, know everything it holds,
/// the stem phase included.
///
/// An offer is judged against what its caller may know (F41,
/// `POOL_OWNER_ROUND.md` §5f): under [`ReadScope::Shown`] an entry held
/// unshown is neither a duplicate nor a conflict to the door, and an offer
/// that is one, or conflicts with one, is answered as the walk would have
/// it admitted ([`Admission::Concealed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadScope {
    /// What this node shows.
    Shown,
    /// Everything it holds, the stem phase included.
    Held,
}

/// A transaction the pool already accounts for (CEN-M1): nothing is
/// judged again. A held one a block carries is made public; nothing else
/// changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplicate {
    /// The pool holds it.
    InPool,
    /// The chain holds it.
    OnChain,
}

/// What [`Pool::admit`] did with a transaction.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// The door admitted it, and the pool holds it, having evicted
    /// `evicted` in the same write to make room (CEN-M10: entries paying
    /// less per weight, the cheapest first).
    Admitted {
        /// What left to make room, in eviction order.
        evicted: Vec<TxHash>,
    },
    /// Already accounted for (CEN-M1).
    Duplicate(Duplicate),
    /// Offered by a caller who may not know what this node holds unshown
    /// ([`ReadScope::Shown`]), and either one of those entries or in
    /// conflict with one: judged against what the caller may know, it found
    /// room, and nothing new is held (F41, `POOL_OWNER_ROUND.md` §5f). The
    /// caller is told what an admission is told. [`FreshWork`] is the proof
    /// the walk ran to the end, and only that walk builds one.
    Concealed(FreshWork),
    /// Refused, and not held: the door's answer.
    Refused(Judged),
    /// Refused, and not held: the pool is full and holds nothing it would
    /// give up for this transaction (CEN-M10; `evict.rs`). Decided before
    /// the door's crypto for a candidate that pays no more per weight than
    /// the cheapest admitted entry.
    PoolFull,
}

/// What the pool could not do — never a judgement about a transaction.
#[derive(Debug)]
pub enum PoolFault<F> {
    /// The chain view faulted, or a judgement against it could not be made
    /// ([`Fault`]).
    Chain(Fault<F>),
    /// The connecting height the door priced against is no longer the tip.
    /// Nothing changed. The caller reads the chain again and judges once
    /// more.
    TipMoved {
        /// The connecting height the window was read at.
        asked: BlockHeight,
        /// The connecting height read again after the window answered above
        /// the tip.
        now: BlockHeight,
    },
}

impl<F> PoolFault<F> {
    /// The door's fault as the pool's. A chain fault stays one. A tip that
    /// moved is named, and the transaction stays unjudged.
    pub(crate) fn door(fault: DoorFault<F>) -> Self {
        match fault {
            DoorFault::Chain(fault) => Self::Chain(fault),
            DoorFault::TipMoved { asked, now } => Self::TipMoved { asked, now },
        }
    }
}

/// One held transaction: the parsed body, its record, the weight and fee,
/// which the bytes say, and what the door's last admission of it left to
/// keep (CEN-M8's cache and more: the review of #1102, S1; `RV-Q4`).
#[derive(Clone, Debug)]
pub(crate) struct Held {
    pub(crate) tx: Arc<Transaction>,
    pub(crate) record: PoolRecord,
    pub(crate) weight: u64,
    pub(crate) fee: AtomicUnits,
    /// The door's step-1 pass and, for an emission claim, its CEN-J25
    /// proofs, when it last admitted this transaction; each holds while its
    /// key does. Nothing for an entry held without the door (a test's
    /// plant).
    pub(crate) kept: Kept,
}

impl Held {
    /// `tx` under `record`, its weight and fee read off its bytes.
    pub(crate) fn of(tx: impl Into<Arc<Transaction>>, record: PoolRecord, kept: Kept) -> Self {
        let tx: Arc<Transaction> = tx.into();
        Self {
            weight: u64::try_from(tx.weight()).unwrap_or(u64::MAX),
            fee: AtomicUnits::from_raw(fee_paid(&tx)),
            tx,
            record,
            kept,
        }
    }

    /// The key images this transaction spends, in input order.
    pub(crate) fn key_images(&self) -> Vec<KeyImage> {
        key_images_of(&self.tx)
    }

    /// This entry's fee per weight.
    pub(crate) fn rate(&self) -> FeeRate {
        FeeRate::new(self.fee.to_raw(), self.weight)
    }

    /// This entry in the order eviction and template selection share.
    pub(crate) fn rank(&self, txid: TxHash) -> AdmissionRank<ReceivedHour> {
        AdmissionRank::new(self.rate(), self.record.received, txid)
    }
}

/// The key images `tx` spends: one per `ToKey` input.
pub(crate) fn key_images_of(tx: &Transaction) -> Vec<KeyImage> {
    tx.prefix
        .inputs
        .iter()
        .filter_map(|input| match input {
            Input::ToKey { key_image, .. } => Some(KeyImage::from_bytes(*key_image)),
            _ => None,
        })
        .collect()
}

/// The pool.
pub struct Pool {
    key_images: KeyImages,
    /// The key images the shown entries spend: what a caller who may not
    /// know the stem phase sees of [`Pool::key_images`] (F41, §5f). Kept
    /// beside it by every write that holds, drops or shows an entry, so
    /// either map answers a lookup in one read.
    shown_images: KeyImages,
    held: BTreeMap<TxHash, Held>,
    /// CEN-M10's limits, read off the chain (`Limits::at`) when the pool is
    /// made and set by the writer at each connect ([`Pool::set_limits`]).
    limits: Limits,
    /// Step 1 already run outside the pool lock, consumed by the next
    /// reconcile.
    prepared: HashMap<TxHash, Result<StatelessPass, InvalidBlock>>,
    /// The tip the entries were last judged against, with the work that
    /// ordered it. `None` when they were not judged at one tip, and from a
    /// rewind until the next judgement ([`Pool::note_committed`]).
    /// [`Pool::judged_at`] is the tip a template compares to its parent.
    judged_at: Option<JudgedTip>,
    /// The blocks committed since the last reconcile, as the connector told
    /// them: what lets the next one look its spends up ([`Committed`]).
    committed: Committed,
    /// The one network this pool judges under for its lifetime (NI-Q4).
    /// Taken at [`Pool::empty`]; admission, reconcile, and a template
    /// selection over this pool read it here rather than taking it again
    /// beside the rule set.
    network: ChainNetwork,
}

/// A tip the pool judged against, and the fork-choice work through it.
///
/// Work, not height, orders two tips: a reorg can land at the same height
/// or a shorter one and still be the chain. A stale snapshot of the lighter
/// tip must not move this, and must not leave it naming the lighter tip
/// after a heavier one was judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JudgedTip {
    tip: Tip,
    work: CumulativeDifficulty,
}

impl core::fmt::Debug for Pool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pool")
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// An empty pool on `network`, its limits read off `chain`
    /// ([`Limits::at`]). The one way a pool is made: there is no file to
    /// open.
    ///
    /// # Errors
    ///
    /// The chain view's.
    pub fn empty<'id, V: ChainView<'id>>(
        chain: &V,
        network: ChainNetwork,
    ) -> Result<Self, Fault<V::Fault>> {
        Ok(Self::with_limits(Limits::at(chain)?, network))
    }

    /// An empty pool under `limits`.
    pub(crate) fn with_limits(limits: Limits, network: ChainNetwork) -> Self {
        Self {
            key_images: KeyImages::default(),
            shown_images: KeyImages::default(),
            held: BTreeMap::new(),
            limits,
            prepared: HashMap::new(),
            judged_at: None,
            committed: Committed::default(),
            network,
        }
    }

    /// The network this pool judges under.
    #[must_use]
    pub const fn network(&self) -> &ChainNetwork {
        &self.network
    }

    /// Admit `tx`, relayed — from a peer or this node's own submit — at
    /// `now`, from a caller who knows `scope`, against `chain` at `at`
    /// under `policy`, on this pool's network: the one way into
    /// the pool from outside it. Not public until the relay's fluff event
    /// says so.
    ///
    /// CEN-M1 first: a transaction the caller may know the pool holds, or
    /// the chain holds, is a [`Duplicate`] and nothing is judged. Then
    /// CEN-M10's rising minimum, then the door, against what the caller may
    /// know. An admitted transaction is held and its key images enter the
    /// map (CEN-M7). An offer the walk found room for that is, or conflicts
    /// with, an entry held unshown is [`Admission::Concealed`] (F41).
    /// Everything else is refused and leaves no trace.
    ///
    /// # Errors
    ///
    /// [`PoolFault::Chain`] if the view faulted; [`PoolFault::TipMoved`] if
    /// the tip dropped under the relay-floor window. Nothing was admitted.
    pub fn admit<'id, V: ChainView<'id>>(
        &mut self,
        tx: Transaction,
        scope: ReadScope,
        now: UnixSeconds,
        chain: &V,
        at: &AtTip,
        policy: &AdmissionPolicy,
    ) -> Result<Admission, PoolFault<V::Fault>> {
        self.admit_from(
            tx,
            Step1::Judge(None),
            Arrival::Relayed,
            scope,
            now,
            chain,
            at,
            policy,
        )
    }

    /// Whether `txid` is a duplicate a caller who knows `scope` may be told
    /// of: the pool holds it and the caller may know (an entry held unshown
    /// is not one under [`ReadScope::Shown`]), or the chain carries it.
    /// Admission answers this first, before any judgement. A door that
    /// verifies outside the pool's lock asks it before verifying, so a
    /// transaction this node already has costs a peer that re-sends it no
    /// proofs. The answer can change once the lock is released, and
    /// admission asks again under it.
    ///
    /// An entry held unshown reads the chain as a transaction the pool does
    /// not hold does, so the answer takes the same time.
    ///
    /// # Errors
    ///
    /// The chain view's fault.
    pub fn duplicate<'id, V: ChainView<'id>>(
        &self,
        txid: &TxHash,
        scope: ReadScope,
        chain: &V,
    ) -> Result<Option<Duplicate>, PoolFault<V::Fault>> {
        if self
            .held
            .get(txid)
            .is_some_and(|held| scope == ReadScope::Held || held.record.public)
        {
            return Ok(Some(Duplicate::InPool));
        }
        if chain
            .has_transaction(txid)
            .map_err(|fault| PoolFault::Chain(Fault::View(fault)))?
        {
            return Ok(Some(Duplicate::OnChain));
        }
        Ok(None)
    }

    /// Admission by `arrival`, from a caller who knows `scope`. A held
    /// transaction a block carries is made public (P2): a block has
    /// published it on every node, and a pool that kept it hidden would
    /// answer peer sync differently for a transaction it held in its stem
    /// phase than for one it did not — a possession oracle for anyone who
    /// can send an alternative block. A refill does not make a held entry
    /// public: it may be this node's own unbroadcast send, and a refill's
    /// sender is not trusted to say it is out.
    #[allow(
        clippy::too_many_arguments,
        reason = "admit's arguments, the prior pass and the arrival"
    )]
    pub(crate) fn admit_from<'id, V: ChainView<'id>>(
        &mut self,
        tx: impl Into<Arc<Transaction>>,
        step1: Step1,
        arrival: Arrival,
        scope: ReadScope,
        now: UnixSeconds,
        chain: &V,
        at: &AtTip,
        policy: &AdmissionPolicy,
    ) -> Result<Admission, PoolFault<V::Fault>> {
        // Shared, never copied: the owner hands over the body it holds.
        let tx: Arc<Transaction> = tx.into();
        let txid = tx.txid_parts().hash;
        if arrival == Arrival::Carried {
            self.publish(&txid);
        }
        if let Some(duplicate) = self.duplicate(&txid, scope, chain)? {
            return Ok(Admission::Duplicate(duplicate));
        }
        let (kept, evicted, work) = match self.walk_fresh(&tx, scope, step1, chain, at, policy)? {
            fresh::Walked::PoolFull => return Ok(Admission::PoolFull),
            fresh::Walked::Refused(judged) => return Ok(Admission::Refused(judged)),
            fresh::Walked::Room {
                kept,
                evicted,
                work,
            } => (kept, evicted, work),
        };
        // F41's one final check: judged against what the caller may know,
        // an offer that is, or conflicts with, an entry held unshown is
        // answered as the walk found it, and nothing is held.
        if scope == ReadScope::Shown && self.hides(&txid, &tx) {
            return Ok(Admission::Concealed(work));
        }
        let record = PoolRecord {
            received: ReceivedHour::of(now),
            public: arrival.is_public(),
        };
        for gone in &evicted {
            self.drop_held(gone);
        }
        self.hold(txid, Held::of(tx, record, *kept));
        if let Some(tip) = at.tip() {
            self.note_admitted(chain, tip);
        }
        Ok(Admission::Admitted { evicted })
    }

    /// Whether `tx` (hash `txid`) is an entry held unshown, or spends a key
    /// image one spends. Every lookup runs whatever the earlier ones found,
    /// so the check takes the same time for an offer it hides and for one
    /// it does not.
    fn hides(&self, txid: &TxHash, tx: &Transaction) -> bool {
        let mut hidden = self.held.get(txid).is_some_and(|held| !held.record.public);
        for key_image in key_images_of(tx) {
            let spent = self.key_images.contains(&key_image);
            let shown = self.shown_images.contains(&key_image);
            hidden |= spent && !shown;
        }
        hidden
    }

    /// Show `txid`: its record is public and its key images join the shown
    /// map. `false` when the pool does not hold it or already shows it.
    pub(crate) fn publish(&mut self, txid: &TxHash) -> bool {
        let Some(held) = self.held.get_mut(txid) else {
            return false;
        };
        if held.record.public {
            return false;
        }
        held.record.public = true;
        self.shown_images.insert(*txid, key_images_of(&held.tx));
        true
    }

    /// Record that this admission judged at `tip`.
    ///
    /// A heavier tip replaces the marker, so a template still holding the
    /// lighter snapshot sees a different parent and evicts nothing. The same
    /// tip refreshes it. Equal work under another hash clears it: the two
    /// chains are not ordered. A lighter tip leaves the marker, so a stale
    /// snapshot cannot blank a heavier one or restore the old identity. A
    /// rewind forgets the marker first ([`Self::note_committed`]), so the
    /// first admission after it, at the tip it left, sets it.
    fn note_admitted<'id, V: HeaderView<'id>>(&mut self, chain: &V, tip: Tip) {
        self.committed.admitted(tip);
        self.judged_at = match tip_with_work(chain, tip) {
            Some(admitted) => judged_tip_after(self.judged_at, admitted),
            None => None,
        };
    }

    /// The reconcile re-judged every entry at `tip`. That tip is the marker,
    /// including when it is lighter than the one an earlier admission saw:
    /// the entries now agree with it. No readable work means they do not.
    pub(crate) fn note_reconciled<'id, V: HeaderView<'id>>(&mut self, chain: &V, tip: Option<Tip>) {
        self.committed.reconciled(tip);
        self.judged_at = tip.and_then(|tip| tip_with_work(chain, tip));
    }

    /// What a write the connector committed did to the tip
    /// (`POOL_OWNER_ROUND.md` §5i, `RV-Q3`): the next reconcile looks its
    /// spends up in the blocks told since this one's, when the chain only
    /// grew ([`crate::committed`]).
    ///
    /// A rewind also forgets the tip the entries were judged at. That tip
    /// may be a block no longer on the chain, and a body the rewind returns
    /// is judged at the lighter tip it left, which leaves a heavier marker
    /// standing ([`Self::note_admitted`]). A template still on the popped
    /// block would then find the pool judged at its parent, refuse the
    /// returned body there, where its image is spent, and evict a body valid
    /// at the chain's tip.
    pub fn note_committed(&mut self, change: TipChange) {
        if matches!(change, TipChange::Rewound) {
            self.judged_at = None;
        }
        self.committed.note(change);
    }

    /// The blocks from the last reconcile's tip to `tip`, for a reconcile
    /// at `tip` to look its spends up in; `None` when the chain did not
    /// only grow, or the pool was not told every block on the way.
    pub(crate) fn extension_to(&self, tip: Option<Tip>) -> Option<Extension> {
        self.committed.extension_to(tip)
    }

    /// The tip the entries were last judged against. `None` before any
    /// judgement against a chain with a tip, after a rewind until the next
    /// judgement, when the last judgement was against a chain of equal work
    /// and a different hash, or when that tip's work could not be read. A template selects only when this is
    /// its own parent; otherwise it would refuse, and evict, entries valid
    /// at the tip they were judged at.
    #[must_use]
    pub const fn judged_at(&self) -> Option<Tip> {
        match self.judged_at {
            Some(JudgedTip { tip, .. }) => Some(tip),
            None => None,
        }
    }

    /// Put `held` in the index and its key images in the map (CEN-M7), and
    /// in the shown map when its record is public.
    pub(crate) fn hold(&mut self, txid: TxHash, held: Held) {
        self.key_images.insert(txid, held.key_images());
        if held.record.public {
            self.shown_images.insert(txid, held.key_images());
        }
        self.held.insert(txid, held);
    }

    /// Entries whose step 1 must run before the next reconcile: none yet
    /// (a planted entry), or a pass that no longer stands at `at` (a reorg
    /// moved its reference's claim, or the rule set changed). A pass whose
    /// reference has no claim at `at` (it aged out of the window, or left
    /// the chain) still stands, without its reference
    /// ([`StatelessPass::standing_under`]): its step 1 is not run again,
    /// and the door refuses it on the view-bound half. The caller runs step
    /// 1 off the owner's thread and stages it ([`Pool::stage_step1`]), so
    /// [`Pool::reconcile`] verifies nothing on it. Reads nothing; verifies
    /// nothing.
    #[must_use]
    pub fn needing_step1(&self, at: &AtTip) -> Vec<(TxHash, Arc<Transaction>)> {
        self.held
            .iter()
            .filter(|(_, held)| {
                !held.kept.pass.as_ref().is_some_and(|pass| {
                    pass.standing_under(&held.tx, at.rule_set(), self.network(), at.claims())
                        .is_some()
                })
            })
            .map(|(txid, held)| (*txid, Arc::clone(&held.tx)))
            .collect()
    }

    /// Remember step 1 for `txid` until the next reconcile consumes it.
    /// An entry that left the pool since the caller read it is ignored.
    pub fn stage_step1(&mut self, txid: TxHash, step1: Result<StatelessPass, InvalidBlock>) {
        if self.held.contains_key(&txid) {
            self.prepared.insert(txid, step1);
        }
    }

    /// Every staged step 1, for the reconcile that consumes them. Taken
    /// before the held index is borrowed.
    pub(crate) fn take_planted(&mut self) -> HashMap<TxHash, Result<StatelessPass, InvalidBlock>> {
        std::mem::take(&mut self.prepared)
    }

    /// Drop `txid` from the index and its key images from both maps.
    pub(crate) fn drop_held(&mut self, txid: &TxHash) {
        if let Some(held) = self.held.remove(txid) {
            self.key_images.remove(txid, held.key_images());
            self.shown_images.remove(txid, held.key_images());
        }
    }

    /// Put a reconcile's outcome in the index: each entry's judgement
    /// (`None` drops it, `Some` is what the door's admission keeps), and the key-image map
    /// the reconcile built beside the live one. The shown map is built
    /// again from what stays.
    pub(crate) fn install(
        &mut self,
        judged: &BTreeMap<TxHash, Option<Kept>>,
        key_images: KeyImages,
    ) {
        for (txid, outcome) in judged {
            match outcome {
                None => {
                    self.held.remove(txid);
                }
                Some(kept) => {
                    if let Some(held) = self.held.get_mut(txid) {
                        held.kept = *kept;
                    }
                }
            }
        }
        self.key_images = key_images;
        let mut shown_images = KeyImages::default();
        for (txid, held) in &self.held {
            if held.record.public {
                shown_images.insert(*txid, held.key_images());
            }
        }
        self.shown_images = shown_images;
    }

    /// The index.
    pub(crate) const fn held(&self) -> &BTreeMap<TxHash, Held> {
        &self.held
    }

    /// The record the pool holds for `txid` — every entry's, the stem phase
    /// included; outside the crate, [`crate::RelayView::record`].
    #[must_use]
    pub(crate) fn record(&self, txid: &TxHash) -> Option<PoolRecord> {
        self.held.get(txid).map(|held| held.record)
    }

    /// How many transactions the pool holds, the stem phase included.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether the pool holds none.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// CEN-M10's limits in force.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Set CEN-M10's limits: the writer's, at each connect, from
    /// [`Limits::at`] over the chain it connected. Entries over a cap that
    /// shrank leave at the next [`Pool::evict`].
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// The key images the pool's entries spend (CEN-M7's map), the stem
    /// phase's included.
    #[must_use]
    pub(crate) fn key_images(&self) -> &KeyImages {
        &self.key_images
    }

    /// Whether the shown map is the one the index implies: the key images
    /// of every public entry, and no others. Test builds only.
    #[cfg(test)]
    pub(crate) fn shown_images_agree(&self) -> bool {
        let mut implied = KeyImages::default();
        for (txid, held) in &self.held {
            if held.record.public {
                implied.insert(*txid, held.key_images());
            }
        }
        implied == self.shown_images
    }
}

#[cfg(any(test, feature = "owner-test-seams"))]
impl Pool {
    /// Hold `tx` under `record` without the door — for the tests of what the
    /// pool does with what it holds (eviction's arithmetic, a reconcile, the
    /// owner's failure paths), never of what it admits. Test builds only.
    pub fn plant(&mut self, tx: Transaction, record: PoolRecord) -> TxHash {
        let txid = tx.txid_parts().hash;
        self.hold(txid, Held::of(tx, record, Kept::default()));
        txid
    }
}

/// The admission's tip with the work through its own header, or `None`
/// when this view does not record that header.
fn tip_with_work<'id, V: HeaderView<'id>>(chain: &V, tip: Tip) -> Option<JudgedTip> {
    match chain.header_at(tip.height) {
        Ok(AtHeight::Recorded(record)) if record.hash == tip.hash => Some(JudgedTip {
            tip,
            work: record.cumulative_difficulty,
        }),
        _ => None,
    }
}

/// The marker after an admission judged at `admitted`.
///
/// Heavier work replaces it. The same tip refreshes it. Equal work under
/// another hash clears it. Lighter work leaves it.
/// The fee `tx` pays. A `Null` ct has no fee field; the door refused that
/// shape before a hold or a rate is read, and a missing field pays nothing.
pub(crate) fn fee_paid(tx: &Transaction) -> u64 {
    tx.fee().unwrap_or(0)
}

fn judged_tip_after(recorded: Option<JudgedTip>, admitted: JudgedTip) -> Option<JudgedTip> {
    match recorded {
        None => Some(admitted),
        Some(at) if at.tip == admitted.tip => Some(admitted),
        Some(at) if admitted.work > at.work => Some(admitted),
        Some(at) if admitted.work == at.work => None,
        Some(at) => Some(at),
    }
}

mod fresh;
pub use fresh::FreshWork;

#[cfg(test)]
#[path = "pool_tests.rs"]
mod pool_tests;
