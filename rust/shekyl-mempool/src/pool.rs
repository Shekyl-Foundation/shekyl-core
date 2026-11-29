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

use shekyl_network::NetworkId;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use shekyl_chain_rules::{
    AdmissionPolicy, AtHeight, ChainView, Fault, HeaderView, InvalidBlock, RuleSet, StatelessPass,
    Tip,
};
use shekyl_difficulty::CumulativeDifficulty;
use shekyl_types::{BlockHeight, KeyImage, TxHash, UnixSeconds};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::Input;
use shekyl_wire::Transaction;

use crate::door::{DoorFault, Judged};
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
    /// Held, unshown, and offered again through a door: the pool did a
    /// fresh offer's work for it and holds nothing new (F41,
    /// `POOL_OWNER_ROUND.md` §5f). A caller who may not know the pool holds
    /// it is told what a fresh submission would be; [`FreshWork`] is the
    /// proof the work was done, and only that work builds one.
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
/// which the bytes say, and the door's stateless pass (CEN-M8's cache and
/// more: the review of #1102, S1).
#[derive(Clone, Debug)]
pub(crate) struct Held {
    pub(crate) tx: Arc<Transaction>,
    pub(crate) record: PoolRecord,
    pub(crate) weight: u64,
    pub(crate) fee: AtomicUnits,
    /// The door's step 1 when it last admitted this transaction, which
    /// holds while its rule set and its claim do; `None` for an entry held
    /// without the door (a test's plant).
    pub(crate) pass: Option<StatelessPass>,
}

impl Held {
    /// `tx` under `record`, its weight and fee read off its bytes.
    pub(crate) fn of(
        tx: impl Into<Arc<Transaction>>,
        record: PoolRecord,
        pass: Option<StatelessPass>,
    ) -> Self {
        let tx: Arc<Transaction> = tx.into();
        Self {
            weight: u64::try_from(tx.weight()).unwrap_or(u64::MAX),
            fee: AtomicUnits::from_raw(fee_paid(&tx)),
            tx,
            record,
            pass,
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
    held: BTreeMap<TxHash, Held>,
    /// CEN-M10's limits, read off the chain (`Limits::at`) when the pool is
    /// made and set by the writer at each connect ([`Pool::set_limits`]).
    limits: Limits,
    /// Step 1 already run outside the pool lock, consumed by the next
    /// reconcile.
    prepared: HashMap<TxHash, Result<StatelessPass, InvalidBlock>>,
    /// The tip the entries were last judged against, with the work that
    /// ordered it. `None` when they were not judged at one tip.
    /// [`Pool::judged_at`] is the tip a template compares to its parent.
    judged_at: Option<JudgedTip>,
    /// The one network this pool judges under for its lifetime (NI-Q4).
    /// Taken at [`Pool::empty`]; admission, reconcile, and a template
    /// selection over this pool read it here rather than taking it again
    /// beside the rule set.
    network: NetworkId,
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
        network: NetworkId,
    ) -> Result<Self, Fault<V::Fault>> {
        Ok(Self::with_limits(Limits::at(chain)?, network))
    }

    /// An empty pool under `limits`.
    pub(crate) fn with_limits(limits: Limits, network: NetworkId) -> Self {
        Self {
            key_images: KeyImages::default(),
            held: BTreeMap::new(),
            limits,
            prepared: HashMap::new(),
            judged_at: None,
            network,
        }
    }

    /// The network this pool judges under.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// Admit `tx`, relayed — from a peer or this node's own submit — at
    /// `now`, against `chain` under `rule_set` and `policy`, on this pool's
    /// network: the one way into the pool from outside it. Not public until
    /// the relay's fluff event says so.
    ///
    /// CEN-M1 first: a transaction the pool or the chain already holds is
    /// a [`Duplicate`] and nothing is judged. Then CEN-M10's rising
    /// minimum, then the door. An admitted transaction is held and its key
    /// images enter the map (CEN-M7). Everything else is refused and leaves
    /// no trace.
    ///
    /// # Errors
    ///
    /// [`PoolFault::Chain`] if the view faulted; [`PoolFault::TipMoved`] if
    /// the tip dropped under the relay-floor window. Nothing was admitted.
    pub fn admit<'id, V: ChainView<'id>>(
        &mut self,
        tx: Transaction,
        now: UnixSeconds,
        chain: &V,
        rule_set: &RuleSet,
        policy: &AdmissionPolicy,
    ) -> Result<Admission, PoolFault<V::Fault>> {
        self.admit_from(
            tx,
            Step1::Judge(None),
            Arrival::Relayed,
            now,
            chain,
            rule_set,
            policy,
        )
    }

    /// [`Pool::admit`] with `prior`, a pass the caller computed for `tx`
    /// before taking the pool ([`crate::stateless`]): the door uses it when
    /// its claim still holds here and judges step 1 again otherwise, so a
    /// submit's verification runs outside whatever lock guards the pool
    /// (the review of #1102, S1).
    ///
    /// # Errors
    ///
    /// As [`Pool::admit`].
    pub fn admit_judged<'id, V: ChainView<'id>>(
        &mut self,
        tx: Transaction,
        prior: Option<StatelessPass>,
        now: UnixSeconds,
        chain: &V,
        rule_set: &RuleSet,
        policy: &AdmissionPolicy,
    ) -> Result<Admission, PoolFault<V::Fault>> {
        self.admit_from(
            tx,
            Step1::Judge(prior),
            Arrival::Relayed,
            now,
            chain,
            rule_set,
            policy,
        )
    }

    /// Whether `txid` is a duplicate: the pool holds it, or the chain
    /// carries it. Admission answers this first, before any judgement. A
    /// door that verifies outside the pool's lock asks it before verifying,
    /// so a transaction this node already has costs a peer that re-sends it
    /// no proofs. The answer can change once the lock is released, and
    /// admission asks again under it.
    ///
    /// # Errors
    ///
    /// The chain view's fault.
    pub fn duplicate<'id, V: ChainView<'id>>(
        &self,
        txid: &TxHash,
        chain: &V,
    ) -> Result<Option<Duplicate>, PoolFault<V::Fault>> {
        if self.held.contains_key(txid) {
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

    /// Admission by `arrival`. A held transaction a block carries is made
    /// public (P2): a block has published it on every node, and a pool
    /// that kept it hidden would answer peer sync differently for a
    /// transaction it held in its stem phase than for one it did not — a
    /// possession oracle for anyone who can send an alternative block.
    #[allow(
        clippy::too_many_arguments,
        reason = "admit's arguments, the prior pass and the arrival"
    )]
    pub(crate) fn admit_from<'id, V: ChainView<'id>>(
        &mut self,
        tx: impl Into<Arc<Transaction>>,
        step1: Step1,
        arrival: Arrival,
        now: UnixSeconds,
        chain: &V,
        rule_set: &RuleSet,
        policy: &AdmissionPolicy,
    ) -> Result<Admission, PoolFault<V::Fault>> {
        // Shared, never copied: the owner hands over the body it holds.
        let tx: Arc<Transaction> = tx.into();
        let txid = tx.txid_parts().hash;
        let public = arrival.is_public();
        match self.duplicate(&txid, chain)? {
            Some(Duplicate::InPool) => {
                // A block published it. A refill does not make a held entry
                // public: it may be this node's own unbroadcast send, and a
                // refill's sender is not trusted to say it is out.
                if arrival == Arrival::Carried {
                    if let Some(held) = self.held.get_mut(&txid) {
                        held.record.public = true;
                    }
                }
                let unshown = self.held.get(&txid).is_some_and(|held| !held.record.public);
                if arrival == Arrival::Relayed && unshown {
                    // F41: an offer of a transaction held unshown is told
                    // what a fresh one would be, so it does a fresh one's
                    // work, against the pool without its own key images,
                    // and holds nothing (`POOL_OWNER_ROUND.md` §5f).
                    let (_walked, work) =
                        self.walk_fresh(&tx, Some(txid), step1, chain, rule_set, policy)?;
                    return Ok(Admission::Concealed(work));
                }
                return Ok(Admission::Duplicate(Duplicate::InPool));
            }
            Some(duplicate) => return Ok(Admission::Duplicate(duplicate)),
            None => {}
        }
        let (walked, _work) = self.walk_fresh(&tx, None, step1, chain, rule_set, policy)?;
        let (pass, evicted) = match walked {
            fresh::Walked::PoolFull => return Ok(Admission::PoolFull),
            fresh::Walked::Refused(judged) => return Ok(Admission::Refused(judged)),
            fresh::Walked::Room { pass, evicted } => (pass, evicted),
        };
        let record = PoolRecord {
            received: ReceivedHour::of(now),
            public,
        };
        for gone in &evicted {
            self.drop_held(gone);
        }
        self.hold(txid, Held::of(tx, record, Some(pass)));
        if let Ok(Some(tip)) = chain.tip() {
            self.note_admitted(chain, tip);
        }
        Ok(Admission::Admitted { evicted })
    }

    /// Record that this admission judged at `tip`.
    ///
    /// A heavier tip replaces the marker, so a template still holding the
    /// lighter snapshot sees a different parent and evicts nothing. The same
    /// tip refreshes it. Equal work under another hash clears it: the two
    /// chains are not ordered. A lighter tip leaves the marker, so a stale
    /// snapshot cannot blank a heavier one or restore the old identity.
    fn note_admitted<'id, V: HeaderView<'id>>(&mut self, chain: &V, tip: Tip) {
        self.judged_at = match tip_with_work(chain, tip) {
            Some(admitted) => judged_tip_after(self.judged_at, admitted),
            None => None,
        };
    }

    /// The reconcile re-judged every entry at `tip`. That tip is the marker,
    /// including when it is lighter than the one an earlier admission saw:
    /// the entries now agree with it. No readable work means they do not.
    pub(crate) fn note_reconciled<'id, V: HeaderView<'id>>(&mut self, chain: &V, tip: Option<Tip>) {
        self.judged_at = tip.and_then(|tip| tip_with_work(chain, tip));
    }

    /// The tip the entries were last judged against. `None` before any
    /// judgement against a chain with a tip, when the last judgement was
    /// against a chain of equal work and a different hash, or when that
    /// tip's work could not be read. A template selects only when this is
    /// its own parent; otherwise it would refuse, and evict, entries valid
    /// at the tip they were judged at.
    #[must_use]
    pub const fn judged_at(&self) -> Option<Tip> {
        match self.judged_at {
            Some(JudgedTip { tip, .. }) => Some(tip),
            None => None,
        }
    }

    /// Put `held` in the index and its key images in the map (CEN-M7).
    pub(crate) fn hold(&mut self, txid: TxHash, held: Held) {
        self.key_images.insert(txid, held.key_images());
        self.held.insert(txid, held);
    }

    /// Entries whose step 1 must run before the next reconcile: none yet
    /// (a file entry), or a pass whose claim no longer holds against
    /// `chain` under `rule_set` (a reorg moved its reference, or the rule
    /// set changed). The caller runs step 1 outside the pool lock and
    /// stages it ([`Pool::stage_step1`]), so [`Pool::reconcile`] verifies
    /// nothing while it holds the pool. Reads the chain; verifies nothing.
    ///
    /// # Errors
    ///
    /// The chain view's.
    pub fn needing_step1<'id, V: ChainView<'id>>(
        &self,
        chain: &V,
        rule_set: &RuleSet,
    ) -> Result<Vec<(TxHash, Arc<Transaction>)>, V::Fault> {
        let connecting = shekyl_chain_rules::Tip::connecting_height(chain.tip()?.as_ref());
        let mut needing = Vec::new();
        for (txid, held) in &self.held {
            let holds = match &held.pass {
                None => false,
                Some(pass) => {
                    let claims = shekyl_chain_rules::ReferenceClaims::for_transaction(
                        chain, connecting, &held.tx,
                    )?;
                    pass.holds_under(&held.tx, rule_set, self.network(), &claims)
                }
            };
            if !holds {
                needing.push((*txid, Arc::clone(&held.tx)));
            }
        }
        Ok(needing)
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

    /// Drop `txid` from the index and its key images from the map.
    pub(crate) fn drop_held(&mut self, txid: &TxHash) {
        if let Some(held) = self.held.remove(txid) {
            self.key_images.remove(txid, held.key_images());
        }
    }

    /// Put a reconcile's outcome in the index: each entry's judgement (`None` drops it, `Some` is the door's pass), and
    /// the key-image map the reconcile built beside the live one.
    pub(crate) fn install(
        &mut self,
        judged: &BTreeMap<TxHash, Option<StatelessPass>>,
        key_images: KeyImages,
    ) {
        for (txid, outcome) in judged {
            match outcome {
                None => {
                    self.held.remove(txid);
                }
                Some(pass) => {
                    if let Some(held) = self.held.get_mut(txid) {
                        held.pass = Some(*pass);
                    }
                }
            }
        }
        self.key_images = key_images;
    }

    /// The index.
    pub(crate) const fn held(&self) -> &BTreeMap<TxHash, Held> {
        &self.held
    }

    /// The index, to change one entry's record.
    pub(crate) fn held_mut(&mut self) -> &mut BTreeMap<TxHash, Held> {
        &mut self.held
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
}

#[cfg(any(test, feature = "owner-test-seams"))]
impl Pool {
    /// Hold `tx` under `record` without the door — for the tests of what the
    /// pool does with what it holds (eviction's arithmetic, a reconcile, the
    /// owner's failure paths), never of what it admits. Test builds only.
    pub fn plant(&mut self, tx: Transaction, record: PoolRecord) -> TxHash {
        let txid = tx.txid_parts().hash;
        self.hold(txid, Held::of(tx, record, None));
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
#[cfg(feature = "owner-test-seams")]
pub use fresh::WalkEnd;

#[cfg(test)]
#[path = "pool_tests.rs"]
mod pool_tests;
