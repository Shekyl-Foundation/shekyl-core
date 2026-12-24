// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an offer's reply is allowed to read.
//!
//! The chain side of both readings is [`KeyedChain`]: lookups by key, and a
//! transaction's height from the snapshot. A view with no transaction index
//! cannot answer that question, so it is not a reading. The pool side
//! differs. Before the proofs, [`KeyedPool`] shows only what the asker may
//! know. After the proofs, [`ProvedReading`] carries every entry the pool
//! holds.

use std::sync::Arc;

use shekyl_chain_rules::{AtHeight, ChainView, HeaderRecord, HeaderView, RuleSet, Tip};
use shekyl_chain_store::store::{ReadSnapshot, SnapshotView, StoreError};
use shekyl_types::archival::BondRecord;
use shekyl_types::{
    BlockHash, BlockHeight, CurveTreeRoot, KeyImage, PCanonicalId, TxHash, UnixSeconds,
};
use shekyl_units::AtomicUnits;
use shekyl_wire::Transaction;

use super::lanes::{Charge, Source};
use crate::block::Offers;
use crate::departure::Departure;
use crate::evict::Evicted;
use crate::pool::{Admission, ReadScope};
use crate::reconcile::Reconciled;
use crate::record::PoolRecord;
use crate::relay::{shown, RelayView};
use crate::template::ShownBody;

/// The rule set in force at a connecting height. The schedule is the
/// chain's; this crate holds no rule.
pub type RulesAt = Arc<dyn Fn(BlockHeight) -> RuleSet + Send + Sync>;

/// The wall clock admission stamps arrivals with.
pub type Wall = Arc<dyn Fn() -> UnixSeconds + Send + Sync>;

/// How an offer arrived. A kept proof result is only ever for a broadcast:
/// a free resend of a stem would show this node had seen it (A3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carriage {
    /// On a stem.
    Stem,
    /// Broadcast.
    Broadcast,
    /// A pool refill this node asked for: public on the sender, which
    /// answers from shown entries only. Admitted shown, and never relayed
    /// again: every peer that could want it asks for its own refill.
    Refill,
}

/// The chain at a reading: keyed lookups only, nothing that scans
/// (ruling D). A lookup whose cost the caller could choose is not here.
/// A transaction's height is read from the snapshot, which is the index;
/// the view is not asked a question it cannot answer.
pub struct KeyedChain<'a, 's> {
    snap: &'a ReadSnapshot<'s>,
    view: &'a SnapshotView<'s>,
}

impl<'a, 's> KeyedChain<'a, 's> {
    /// The chain `snap` views.
    pub(super) fn new(snap: &'a ReadSnapshot<'s>, view: &'a SnapshotView<'s>) -> Self {
        Self { snap, view }
    }

    /// The chain's tip, or `None` before its first block.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn tip(&self) -> Result<Option<Tip>, StoreError> {
        HeaderView::tip(self.view)
    }

    /// The header at `height`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn header_at(&self, height: BlockHeight) -> Result<AtHeight<HeaderRecord>, StoreError> {
        HeaderView::header_at(self.view, height)
    }

    /// The height of the block `hash`, if this chain holds it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, StoreError> {
        ChainView::height_of(self.view, hash)
    }

    /// Whether the chain has spent `key_image`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn has_key_image(&self, key_image: &KeyImage) -> Result<bool, StoreError> {
        ChainView::has_key_image(self.view, key_image)
    }

    /// The height of the block that carries `txid`, if one does.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn tx_height(&self, txid: &TxHash) -> Result<Option<BlockHeight>, StoreError> {
        Ok(self.snap.tx_location(txid)?.map(|location| location.height))
    }

    /// The curve tree's root at `height`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, StoreError> {
        ChainView::root_at(self.view, height)
    }

    /// The curve tree's depth at `height`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn depth_at(&self, height: BlockHeight) -> Result<AtHeight<u8>, StoreError> {
        ChainView::depth_at(self.view, height)
    }

    /// The bond record of `persona`, if it has one.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn bond_record(&self, persona: &PCanonicalId) -> Result<Option<BondRecord>, StoreError> {
        ChainView::bond_record(self.view, persona)
    }
}

/// What an offer's source may know of the pool ([`ReadScope`]): the
/// operator everything it holds, anyone else what it shows. One answer for
/// the first reading and for the admission, so the two cannot drift.
pub(super) const fn scope_of(source: Source) -> ReadScope {
    match source {
        Source::Operator => ReadScope::Held,
        Source::Peer(_) | Source::Rpc(_) => ReadScope::Shown,
    }
}

/// The pool at the first reading: keyed lookups only, and only what the
/// asker may know (ruling C). A peer or a foreign caller sees what this
/// node shows; the operator also sees what it holds unpublished.
pub struct KeyedPool<'a> {
    view: RelayView<'a>,
    scope: ReadScope,
}

impl<'a> KeyedPool<'a> {
    /// `view` as a caller who knows `scope` may read it.
    pub(super) fn new(view: RelayView<'a>, scope: ReadScope) -> Self {
        Self { view, scope }
    }

    /// `txid`'s record, if the pool holds it and the asker may know.
    #[must_use]
    pub fn record(&self, txid: &TxHash) -> Option<PoolRecord> {
        self.view
            .record(txid)
            .filter(|record| self.scope == ReadScope::Held || shown(record))
    }

    /// The entry spending `key_image`, if one does and the asker may know.
    #[must_use]
    pub fn spender(&self, key_image: &KeyImage) -> Option<TxHash> {
        let txid = self.view.key_images().spender(key_image)?;
        self.record(&txid).map(|_| txid)
    }
}

/// What the owner read when it took an offer: keyed lookups only.
pub struct FirstReading<'a, 's> {
    /// The chain.
    pub chain: KeyedChain<'a, 's>,
    /// The pool, as far as the asker may know it.
    pub pool: KeyedPool<'a>,
    /// The rule set at the connecting height.
    pub rule_set: &'a RuleSet,
}

/// What the owner read when it applied a verdict after the proofs.
///
/// The chain is the same keyed lookups as [`FirstReading`]. The pool is
/// every entry it holds: the proofs have run, so a refusal can be named
/// from a stem the first reading did not show.
pub struct ProvedReading<'a, 's> {
    /// The chain, keyed lookups only.
    pub chain: KeyedChain<'a, 's>,
    /// Every entry the pool holds.
    pub pool: RelayView<'a>,
}

/// What the owner read when it answered an offer.
pub enum Facts<'r, 'a, 's> {
    /// Answered before the proofs ran (a duplicate the asker may know, a
    /// policy refusal): keyed lookups only, as far as the asker may know.
    /// An answer that costs nothing must not read what the proofs pay for.
    Keyed(&'r FirstReading<'a, 's>),
    /// Answered after the proofs: the keyed chain, and every pool entry.
    Proved(&'r ProvedReading<'a, 's>),
}

/// What became of an offer.
#[derive(Debug)]
pub enum Answer {
    /// The door's answer, or the pool's.
    Settled(Admission),
    /// Past its source's own bound; the newest offer is the one ignored.
    Ignored,
    /// Its source closed, or was refused as malformed, while it waited.
    Dropped,
    /// A caller's offer waited until its reference block was older than any
    /// a transaction may name at this node's tip (CEN-I11's window): no
    /// block after that tip can hold it, so it waits no longer. It comes
    /// with the keyed facts, and it holds no worker: no proof is run.
    AgedOut,
    /// The owner could not judge it. Never a judgement about the
    /// transaction, so it releases nothing.
    Fault,
}

/// Where an offer's verdict goes. The first reading runs on the owner's
/// thread, and so does every verdict the owner gives, the
/// [`Answer::Fault`] included that an offer it held, or left in its inbox,
/// is given as the owner ends ([`OwedReply`]). Only the door's own answers
/// run on the thread that offered: an offer past its source's bound
/// ([`Answer::Ignored`]), and one sent after the owner stopped
/// ([`Answer::Fault`]).
pub trait OfferReply: Send {
    /// The first reading, when the owner takes the offer.
    fn first_reading(&mut self, _reading: &FirstReading<'_, '_>) {}

    /// The owner could not judge a caller's offer at once: it waits its
    /// turn, and its verdict still comes to [`Self::answered`]. Told at
    /// most once, on the owner's thread, as the owner goes idle with the
    /// offer still waiting: while the node is behind, or while no proof
    /// worker is free for it. A peer's offer is never told: it waits as
    /// it always has (A4).
    fn queued(&mut self) {}

    /// The verdict, with what the owner read when it gave it. `None` when
    /// the chain or the pool could not be read.
    fn answered(self: Box<Self>, answer: Answer, facts: Option<Facts<'_, '_, '_>>);
}

/// What an offer owes, paid once and together: its verdict to its caller,
/// and its bytes back to its source's bound. The charge is released as the
/// verdict is given, never after, so a caller that offers again on its
/// verdict finds its bound as the owner left it (an offer stays charged
/// until the owner is done with it, and it is done once it answers). It is
/// paid where the offer's way ends, and an offer dropped unanswered pays as
/// a [`Answer::Fault`] as it drops: one left in the outside inbox when the
/// owner stops, or sent to it after, or held by the owner as it ends. So no
/// path that loses an offer can leave its caller waiting or its bound held.
pub(super) struct OwedReply {
    owed: Option<(Charge, Box<dyn OfferReply>)>,
    /// Whether its reply was told it waits ([`OfferReply::queued`]).
    queued: bool,
    /// Whether its reference was asked against the tip this offer has seen.
    /// Cleared in effect when the tip moves: [`asks_age`](super::relayed::asks_age)
    /// asks every caller again then, and the bit is set once that ask lands.
    age_asked: bool,
}

impl OwedReply {
    pub(super) fn new(charge: Charge, reply: Box<dyn OfferReply>) -> Self {
        Self {
            owed: Some((charge, reply)),
            queued: false,
            age_asked: false,
        }
    }

    /// The first reading, when the owner takes the offer.
    pub(super) fn first_reading(&mut self, reading: &FirstReading<'_, '_>) {
        if let Some((_, reply)) = &mut self.owed {
            reply.first_reading(reading);
        }
    }

    /// Tell the reply its offer waits, once.
    pub(super) fn queued(&mut self) {
        if self.queued {
            return;
        }
        if let Some((_, reply)) = &mut self.owed {
            self.queued = true;
            reply.queued();
        }
    }

    /// The offer's reference was asked against the tip the owner has now.
    pub(super) const fn note_age_asked(&mut self) {
        self.age_asked = true;
    }

    /// Whether the reference was asked since the offer arrived, at a tip
    /// that has not moved since.
    pub(super) const fn age_was_asked(&self) -> bool {
        self.age_asked
    }

    /// Pay: the bytes back, then the verdict.
    pub(super) fn answered(mut self, answer: Answer, facts: Option<Facts<'_, '_, '_>>) {
        self.pay(answer, facts);
    }

    fn pay(&mut self, answer: Answer, facts: Option<Facts<'_, '_, '_>>) {
        if let Some((charge, reply)) = self.owed.take() {
            drop(charge);
            reply.answered(answer, facts);
        }
    }
}

impl Drop for OwedReply {
    fn drop(&mut self) {
        self.pay(Answer::Fault, None);
    }
}

/// What the owner tells the rest of the node. One sender for each fact, so
/// no caller has to remember to report it.
#[derive(Debug)]
pub enum PoolEvent {
    /// A transaction was admitted.
    Admitted {
        /// The transaction.
        txid: TxHash,
        /// Who offered it.
        source: Source,
        /// How it arrived.
        carriage: Carriage,
    },
    /// These left the pool, each with why ([`Departure`]).
    Departed(Vec<(TxHash, Departure)>),
    /// The set of shown transactions changed.
    ShownChanged,
}

/// Told every [`PoolEvent`].
pub type EventSink = Arc<dyn Fn(PoolEvent) + Send + Sync>;

/// Why a reconcile at the tip did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReconciled {
    /// The chain could not be read. The next tip tries again.
    ChainUnread,
    /// A worker could not read the chain for an entry. The pool's judged-at
    /// tip did not move, so no template reads the pool as judged here; the
    /// next tip tries again.
    Unjudged,
    /// The tip moved while the pool was being judged. The move's own
    /// reconcile follows.
    TipMoved,
}

/// What a reconcile at the tip came to.
pub type TipDone = Result<Reconciled, NotReconciled>;

/// What became of the bodies a block returned or listed.
#[derive(Debug)]
pub struct CarriedAnswer {
    /// Each body judged, with the pool's answer, and those the pool could
    /// not judge.
    pub offers: Offers<StoreError>,
    /// Bodies kept for the next reconcile: the chain could not be read for
    /// them, or the tip moved under them.
    pub parked: Vec<TxHash>,
}

/// One pool entry as a read hands it back: shared, so the copy and the
/// serialisation are the asker's, on the asker's task.
#[derive(Clone, Debug)]
pub struct PoolRow {
    /// Its id.
    pub id: TxHash,
    /// The transaction.
    pub tx: Arc<Transaction>,
    /// Its weight.
    pub weight: u64,
    /// The fee it pays.
    pub fee: AtomicUnits,
    /// Whether the node shows it.
    pub shown: bool,
    /// The key images it spends.
    pub key_images: Arc<[KeyImage]>,
}

/// The answer to a read: the entries in scope.
pub type PoolRead = Arc<[PoolRow]>;

/// Why an outside door's read was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRead {
    /// This door's previous read has not been answered yet: one at a time.
    Waiting,
    /// The owner has stopped.
    Stopped,
}

/// The template's first question: the shown bodies, if the pool was judged
/// at this parent.
#[derive(Debug)]
pub enum ShownAnswer {
    /// The shown bodies.
    Bodies(Vec<ShownBody>),
    /// The pool was not judged at the parent.
    OnAnotherTip,
}

/// The template's second question: evict what its selection refused, if
/// the pool is still judged at this parent and still holds what it listed.
#[derive(Debug)]
pub enum EvictAnswer {
    /// Done, with what left.
    Evicted(Vec<(TxHash, Evicted)>),
    /// The pool is no longer judged at the parent.
    OnAnotherTip,
    /// A listed body has left the pool.
    BodyGone,
}
