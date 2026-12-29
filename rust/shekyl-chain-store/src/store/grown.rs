// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A fixture chain that lists real spends.
//!
//! [`Listed`] is the vocabulary a test writes. [`Grown`] realises it over
//! the wallet-side tree and judges the block through [`Grown::judge_listing`],
//! the one root-endow-judge-record step the connect loops share. The
//! candidate builder, the pricer and the two-stage judge stay in the parent:
//! this module calls them, and a refusal path that must not record calls
//! them directly.
//!
//! Items are `pub(in super::super)` — visible to the store module, which is
//! what `pub(super)` meant when this code lived in `connect_fixtures`. A
//! `pub(super)` item here would be visible only to that parent, and a parent
//! cannot re-export an item further than the item itself is visible.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_chain_rules::harness::fixture;
use shekyl_chain_rules::{Candidate, ChainValid, Corrupt, RuleSet};
use shekyl_crypto_pq::held_key_image::HeldKeyImage;
use shekyl_crypto_pq::CryptoError;
use shekyl_harness_spender::{
    complete_tree, first_spending_height, Linked, MinerWallet, PostedBond, Spender,
};
use shekyl_harness_wallet::coinbase::repay;
use shekyl_types::{BlockHash, BlockHeight, KeyImage};
use shekyl_units::AtomicUnits;
use shekyl_wire::{Block, Ct, Input, Transaction};

use super::super::store_tests::TestErr;
use super::super::*;
use super::{
    batch_root_going_into, candidate_carrying, judge_or_corrupt_as, root_going_into, Identity,
};

/// What a fixture block lists. A chain is a `&[Vec<Listed>]`, one entry
/// per height from genesis; `connect_chain*` realises each block's entries
/// when that block is built, so a spend is made over the chain as it
/// stands at its height. The body variant is as large as a transaction
/// and the spend one eight bytes; a listing is a few entries a test wrote
/// out, never a collection the difference would cost anything in.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub(in super::super) enum Listed {
    /// A **real spend**, paying `fee`: of the lowest coinbase that has
    /// matured for the connecting height ([`FIRST_SPEND_HEIGHT`] blocks
    /// below it or more) and that no block on the chain spent, two outputs
    /// back to the miner — the spender's shape ([`Grown::spend_of`]). Its
    /// one input carries a PQC auth, so the txid is 4-part
    /// (`pqc_auth_hash: Some(_)`), the shape that writes a
    /// `txs_pqc_auth_hash` row (amendment A3, `PDM-Q-F26` leg 1). A block
    /// listing `n` spends needs `n` matured coinbases unspent; at
    /// `FIRST_SPEND_HEIGHT` there is one, and each block above it matures
    /// one more ([`prefix_maturing`]).
    Spend { fee: u64 },
    /// A **real join**: the zero-fee spend [`Listed::Spend`] makes, with
    /// the `JoinMarket` post of the persona at `slot` ([`Persona::at`])
    /// riding it ([`Grown::join`]) — a complete-tree bond at
    /// [`JOIN_ENDPOINT`], the one post the production constructors build
    /// over no closed shard. A join funds its bond from a spend, and
    /// CEN-J27 judges that spend as CEN-I13/I15 judge any other, so a
    /// join's reference and proof are the chain's to make as a spend's are
    /// — it is listed, never held. It opens the persona's `archival_bond`
    /// row.
    Join { slot: u32 },
    /// A **real Release** of the persona at `slot`'s whole bond,
    /// `bonded_total`, riding a zero-fee spend of two coinbases
    /// ([`Grown::release`]), so the block needs two matured. CEN-J16 judges it over the record the chain
    /// holds, so the persona must have joined in an earlier block.
    Release { slot: u32, bonded_total: u64 },
    /// A **real compact join**: [`Listed::Join`] with the persona at
    /// `slot` holding `shards` ([`Grown::join_shards`]). CEN-J15 judges
    /// it: every shard must be closed, final and priced at the parent.
    JoinShards { slot: u32, shards: Vec<u64> },
}

/// The endpoint every fixture join names. No landed rule reads a record's
/// endpoint (the challenger side, CEN-J1/J10, is pending), so one value
/// serves every persona.
const JOIN_ENDPOINT: [u8; 32] = [0xEE; 32];

/// A zero-fee [`Listed::Spend`].
pub(in super::super) const fn spend() -> Listed {
    Listed::Spend { fee: 0 }
}

/// A [`Listed::Spend`] paying `fee` — what a test needs when the block
/// must **burn**: CEN-F17 splits the listed fees, and a chain of zero-fee
/// bodies destroys nothing whatever else it does. The fee comes out of the
/// spent coinbase's reward, so it is bounded by what the chain paid that
/// coinbase.
pub(in super::super) const fn spend_paying(fee: u64) -> Listed {
    Listed::Spend { fee }
}

/// The first height at which a block may list a spend: the spender crate's
/// [`first_spending_height`] under the genesis rule set. A spend needs a
/// coinbase that has **matured** — unlocked (`mined_money_unlock_window`
/// blocks after its height, CEN-I9), in the tree (it enters with the drain
/// of the block that unlocked it), and referenced from a header at least
/// `REFERENCE_BLOCK_MIN_AGE` blocks old (CEN-I11) — and the oldest coinbase
/// any chain has is genesis's, so the first spend sits `window + 1 +
/// MIN_AGE` blocks up, spending block 0's. Every chain here that lists a
/// spend starts with this many coinbase-only blocks ([`spendable_prefix`]);
/// a fixture chain listing a spend lower is asking the store to record
/// what consensus refuses. Along a chain, the coinbase that matures for
/// height `h` is block `h − FIRST_SPEND_HEIGHT`'s.
pub(in super::super) const FIRST_SPEND_HEIGHT: u64 =
    first_spending_height(&RuleSet::GENESIS).to_raw();

/// A fixture block's ordinal as an index into a hash list.
pub(in super::super) fn at(height: BlockHeight) -> usize {
    usize::try_from(height.to_raw()).expect("a fixture height fits usize")
}

/// Coinbase-only blocks through the height below `height`, then `listed`
/// from `height` up — so a listing in a test reads as offsets from the
/// height its first block connects at.
pub(in super::super) fn prefix_to(
    height: BlockHeight,
    listed: Vec<Vec<Listed>>,
) -> Vec<Vec<Listed>> {
    let mut all: Vec<Vec<Listed>> = (0..height.to_raw()).map(|_| Vec::new()).collect();
    all.extend(listed);
    all
}

/// [`prefix_to`] `FIRST_SPEND_HEIGHT` — the first block of `listed` is the
/// first that may spend, and it finds exactly one coinbase (genesis's)
/// matured.
pub(in super::super) fn spendable_prefix(listed: Vec<Vec<Listed>>) -> Vec<Vec<Listed>> {
    prefix_to(BlockHeight::from_raw(FIRST_SPEND_HEIGHT), listed)
}

/// The lowest height whose block finds `n` coinbases matured and
/// unspent on a chain that has spent nothing: the coinbases that have
/// matured for height `h` are blocks `0 ..= h − FIRST_SPEND_HEIGHT`'s —
/// one at `FIRST_SPEND_HEIGHT`, one more per block above — so `n` of them
/// at `FIRST_SPEND_HEIGHT + n − 1`. A test listing `n` spends in one block
/// puts the block here or higher ([`prefix_to`]).
pub(in super::super) const fn height_maturing(n: u64) -> BlockHeight {
    BlockHeight::from_raw(FIRST_SPEND_HEIGHT + n - 1)
}

/// `tx` anchored for a block connecting at `height` on the chain whose
/// block hashes are `hashes`: the harness's [`fixture::anchored_at`]. A
/// serve credit stays as it is at any height. An emission — including one
/// with no fee input, CEN-J21 — is anchored to the block
/// `REFERENCE_BLOCK_MIN_AGE` below, the newest CEN-I11 admits
/// ([`fixture::newest_admissible_reference`]), one anchoring body with
/// the rules harness's so the store cannot anchor a body differently from
/// the crate that judges it; it panics below `REFERENCE_BLOCK_MIN_AGE`.
/// Spends are not anchored here: a spend is **built** at its height, by
/// [`Grown::spend_of`], reference and proof together.
pub(in super::super) fn anchor(
    hashes: &[BlockHash],
    height: BlockHeight,
    tx: Transaction,
) -> Transaction {
    fixture::anchored_at(hashes, height.to_raw(), tx)
}

/// Key images of coinbases the harness miner holds.
///
/// `by_height[h]` is block `h`'s coinbase when the miner holds it, and
/// `None` when the coinbase opened and the miner does not. `by_image` is
/// the same fact from image to height, so a recorded block's listed image
/// names the coinbase it spent. Noted in height order through the coinbases
/// matured for the next block, and cut back by [`Grown::pop`]: the cache
/// stays here, because a pop rebuilds the spender and would otherwise
/// decapsulate every surviving coinbase again.
struct HeldCoinbases {
    by_height: Vec<Option<KeyImage>>,
    by_image: BTreeMap<KeyImage, BlockHeight>,
}

impl HeldCoinbases {
    fn new() -> Self {
        Self {
            by_height: Vec::new(),
            by_image: BTreeMap::new(),
        }
    }

    /// The height whose coinbase is noted next: one past the highest noted.
    fn next(&self) -> BlockHeight {
        BlockHeight::from_raw(self.by_height.len() as u64)
    }

    fn image_at(&self, height: BlockHeight) -> Option<KeyImage> {
        self.by_height.get(at(height)).copied().flatten()
    }

    /// The coinbase `image` spends, when the miner holds that coinbase.
    fn height_of(&self, image: KeyImage) -> Option<BlockHeight> {
        self.by_image.get(&image).copied()
    }

    /// Note block `height`'s coinbase. Heights arrive in order. A coinbase
    /// that does not open, or a second coinbase carrying an image already
    /// noted, is a broken harness block: the fill stops, and the coinbase
    /// is not recorded as unspent.
    fn note(&mut self, height: BlockHeight, opened: Result<HeldKeyImage, CryptoError>) {
        assert_eq!(
            self.next(),
            height,
            "coinbase images are noted in height order"
        );
        let image = match opened {
            Ok(HeldKeyImage::Held(image)) => Some(image),
            Ok(HeldKeyImage::NotHeld) => None,
            Err(error) => panic!("block {height}'s coinbase did not open: {error}"),
        };
        if let Some(image) = image {
            let earlier = self.by_image.insert(image, height);
            assert!(
                earlier.is_none(),
                "blocks {earlier:?} and {height} carry one coinbase key image"
            );
        }
        self.by_height.push(image);
    }

    /// Forget the coinbases at `height` and above. A popped block's
    /// coinbase pays another output when that height is mined again.
    fn truncate_to(&mut self, height: BlockHeight) {
        for image in self
            .by_height
            .drain(at(height).min(self.by_height.len())..)
            .flatten()
        {
            self.by_image.remove(&image);
        }
    }
}

/// A chain as the store connected it, with the wallet-side tree a real
/// spend is made in ([`Spender`]) kept in step with the store's: every
/// block recorded asserts the two agree on the root going into it — the
/// second-oracle property the spender crate states (its docs) — so a spend
/// built here is valid against the root the header it references carries,
/// and a disagreement is found at the block that opened it, not at CEN-I15
/// some heights later.
///
/// The chain also keeps **which coinbases its blocks spent** (by the key
/// images its listed inputs carry), so [`Self::spend`] names a coinbase
/// CEN-I7 has not seen spent and two spends built for one block name two.
pub(in super::super) struct Grown {
    /// The identity the chain carries: what its spends sign under, the
    /// miner its coinbases pay, and the genesis its judge pins.
    identity: Identity,
    /// Each connected block's hash — the priced block's identity
    /// (`judge_under` docs), what a body anchors on.
    pub(in super::super) hashes: Vec<BlockHash>,
    spender: Spender,
    /// Each connected block as judged, with the bodies it listed: what
    /// the wallet-side tree is rebuilt from when a block is popped
    /// ([`Self::pop`]; the client only grows).
    blocks: Vec<(Block, Vec<Transaction>)>,
    /// Coinbase heights a connected block's listed input spent.
    spent: BTreeSet<u64>,
    /// Per connected height, the coinbases its spends took — undone by
    /// [`Self::pop`].
    spent_at: Vec<Vec<u64>>,
    /// Per connected height, the key images its listed inputs carried —
    /// what the spent-image rows and the block digest record — so a test
    /// reads the image a block spent off the chain ([`Self::images_at`])
    /// rather than naming it.
    images: Vec<Vec<[u8; 32]>>,
    /// The coinbase heights taken by spends [`Self::spend_posting`] built and
    /// no block has recorded yet.
    /// [`Self::spend`] skips these coinbases, so two spends for one block
    /// differ. [`Self::record`] forgets the reservation. A spend the block
    /// did not list was not spent. What a connected block did spend is its
    /// listed image looked up in `held_coinbases`, whether or not this
    /// chain built the spend.
    building: BTreeSet<u64>,
    /// Coinbases the miner holds, by key image. A replayed forged chain
    /// ([`super::super::forged_fill`]) built none of its spends; the
    /// listed image is how that chain names the coinbase it took.
    held_coinbases: HeldCoinbases,
}

impl Grown {
    /// An empty chain — for a test that connects its blocks by hand
    /// ([`Self::realise`], [`Self::record`]).
    pub(in super::super) fn new() -> Self {
        Self::carrying(Identity::Harness)
    }

    /// An empty chain carrying `identity`: [`Identity::Regtest`] for a
    /// forged chain replayed into the store ([`Self::judge_as_built`]) and
    /// the blocks a test builds on top of it.
    pub(in super::super) fn carrying(identity: Identity) -> Self {
        Self {
            identity,
            hashes: Vec::new(),
            spender: Spender::on::<Linked<'_>>(identity.network_id(), &[]),
            blocks: Vec::new(),
            spent: BTreeSet::new(),
            spent_at: Vec::new(),
            images: Vec::new(),
            building: BTreeSet::new(),
            held_coinbases: HeldCoinbases::new(),
        }
    }

    /// The next connecting height.
    pub(in super::super) fn height(&self) -> BlockHeight {
        BlockHeight::from_raw(self.hashes.len() as u64)
    }

    /// The tip's hash; `BlockHash::NULL` for an empty chain.
    pub(in super::super) fn tip(&self) -> BlockHash {
        self.hashes.last().copied().unwrap_or(BlockHash::NULL)
    }

    /// The key images the block connected at `height` spent, in listing
    /// order ([`key_images`] over its listed bodies).
    pub(in super::super) fn images_at(&self, height: BlockHeight) -> &[[u8; 32]] {
        &self.images[at(height)]
    }

    /// The identity the chain carries.
    pub(in super::super) const fn identity(&self) -> Identity {
        self.identity
    }

    /// The coinbases matured for the block connecting next and spent by no
    /// block on this chain, lowest first — `first ..= height −
    /// FIRST_SPEND_HEIGHT` less [`Self::spent`] ([`height_maturing`]),
    /// where `first` is the lowest coinbase the miner holds
    /// ([`Identity::first_held_coinbase`]).
    pub(in super::super) fn matured(&self) -> Vec<u64> {
        let Some(newest) = self.height().to_raw().checked_sub(FIRST_SPEND_HEIGHT) else {
            return Vec::new();
        };
        (self.identity.first_held_coinbase()..=newest)
            .filter(|h| !self.spent.contains(h))
            .collect()
    }

    /// A real spend for the block connecting next, paying `fee`, of the
    /// lowest matured coinbase no block spent and no earlier
    /// [`Self::spend`] for this block took — [`Listed::Spend`] realised.
    /// Panics when none has matured: the chain is below
    /// `FIRST_SPEND_HEIGHT`, or the block lists more spends than
    /// [`height_maturing`] allows at its height.
    pub(in super::super) fn spend(&mut self, fee: u64) -> Transaction {
        let coinbase = self.next_coinbase();
        self.spend_of(coinbase, fee)
    }

    /// A real join for the block connecting next — [`Listed::Join`]
    /// realised: [`Self::spend`]'s zero-fee spend of the next matured
    /// coinbase, carrying the complete-tree `JoinMarket` post of the
    /// persona at `slot` at [`JOIN_ENDPOINT`]
    /// ([`Spender::spend_coinbase_posting`]). The bond is a sink the
    /// spend's outputs shrink by, so the coinbase must pay at least the
    /// bond floor over the fee — every fixture coinbase does.
    pub(in super::super) fn join(&mut self, slot: u32) -> Transaction {
        let coinbase = self.next_coinbase();
        let persona = self.identity.persona(slot);
        let bond = persona.join(complete_tree(), JOIN_ENDPOINT, self.spender.network());
        self.spend_posting(coinbase, 0, Some(&bond))
    }

    /// A real compact join for the block connecting next —
    /// [`Listed::JoinShards`]: [`Self::join`] with the persona at `slot`
    /// holding `shards` in place of the complete tree.
    pub(in super::super) fn join_shards(&mut self, slot: u32, shards: &[u64]) -> Transaction {
        let coinbase = self.next_coinbase();
        let persona = self.identity.persona(slot);
        let bond = persona.join(
            shekyl_harness_spender::shard_set(shards.to_vec()),
            JOIN_ENDPOINT,
            self.spender.network(),
        );
        self.spend_posting(coinbase, 0, Some(&bond))
    }

    /// A real Release for the block connecting next — [`Listed::Release`]:
    /// the persona at `slot`'s production Release of `bonded_total`
    /// ([`Persona::release`]), riding a zero-fee spend of the two lowest
    /// matured unspent coinbases: a release spends two (CEN-H22).
    pub(in super::super) fn release(&mut self, slot: u32, bonded_total: u64) -> Transaction {
        let coinbases = self.next_coinbases::<PERSONA_SPENDS>();
        let persona = self.identity.persona(slot);
        let bond = persona.release(bonded_total);
        self.spends_posting(&coinbases, 0, Some(&bond))
    }

    /// The lowest matured coinbase no block spent and no spend built for
    /// this block took.
    fn next_coinbase(&self) -> u64 {
        let [coinbase] = self.next_coinbases();
        coinbase
    }

    /// The `N` lowest matured coinbases no block spent and no spend built
    /// for this block took. Panics when fewer have matured: the chain is
    /// below `FIRST_SPEND_HEIGHT`, or the block lists more spends than
    /// [`height_maturing`] allows at its height.
    fn next_coinbases<const N: usize>(&self) -> [u64; N] {
        let free: Vec<u64> = self
            .matured()
            .into_iter()
            .filter(|h| !self.building.contains(h))
            .take(N)
            .collect();
        free.try_into().unwrap_or_else(|found: Vec<u64>| {
            panic!(
                "{} of {N} coinbases matured unspent for height {}: the first spend sits at \
                 {FIRST_SPEND_HEIGHT}, and a block at height h finds at most \
                 h − {FIRST_SPEND_HEIGHT} + 1 matured",
                found.len(),
                self.height()
            )
        })
    }

    /// A real spend for the block connecting next of block `coinbase`'s
    /// coinbase, paying `fee` and the rest back to the miner in two
    /// outputs, anchored at the newest reference CEN-I11 admits
    /// ([`Spender::spend_coinbase`]). The caller names a coinbase in
    /// [`Self::matured`]; the spender's path assembly asserts it is in the
    /// tree, and CEN-I7 refuses the block if the chain already spent it.
    /// The spending wallet is the miner's — the one every fixture coinbase
    /// pays.
    ///
    /// Proving costs about two seconds, so the spend is memoised across
    /// the process by what determines it ([`Self::spend_posting`]).
    pub(in super::super) fn spend_of(&mut self, coinbase: u64, fee: u64) -> Transaction {
        self.spend_posting(coinbase, fee, None)
    }

    /// [`Self::spend_of`] with a bond post riding the spend
    /// ([`Spender::spend_coinbase_posting`]): the post is the prefix's one
    /// extra input and its term moves the outputs — a join's bond is a
    /// sink they shrink by.
    ///
    /// Proving costs about two seconds, so the spend is memoised across
    /// the process by what determines it: the reference block's hash
    /// (which commits to every block through the reference — the spent
    /// coinbase, its amount and the tree the path is read from), the
    /// coinbase, the connecting height, the fee, and the post's wire bytes
    /// (a persona's post names its keys, holdings and endpoint; two
    /// personas' joins over one coinbase differ). A stale hit cannot pass
    /// silently: a proof over another chain fails CEN-I15 at judge.
    pub(in super::super) fn spend_posting(
        &mut self,
        coinbase: u64,
        fee: u64,
        bond: Option<&PostedBond<'_>>,
    ) -> Transaction {
        self.spends_posting(&[coinbase], fee, bond)
    }

    /// [`Self::spend_posting`] over `coinbases`, which a post may take two
    /// of.
    fn spends_posting(
        &mut self,
        coinbases: &[u64],
        fee: u64,
        bond: Option<&PostedBond<'_>>,
    ) -> Transaction {
        let connecting = self.height().to_raw();
        let reference = shekyl_chain_rules::newest_admissible_reference(self.height())
            .expect("a spending height has a reference");
        let posted = bond.map(|bond| {
            let mut bytes = Vec::new();
            bond.input
                .write(&mut bytes)
                .expect("a bond post input writes");
            bytes
        });
        let key = ProvedKey {
            reference: self.hashes[at(reference)],
            coinbases: coinbases.to_vec(),
            connecting,
            fee,
            bond_wire: posted,
        };
        let mut proved = PROVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = proved
            .entry(key)
            .or_insert_with(|| {
                let miner = MinerWallet::harness();
                let connecting = BlockHeight::from_raw(connecting);
                match (coinbases, bond) {
                    (&[coinbase], bond) => self.spender.spend_coinbase_posting(
                        miner,
                        BlockHeight::from_raw(coinbase),
                        connecting,
                        fee,
                        bond,
                    ),
                    (several, Some(bond)) => {
                        let heights: Vec<BlockHeight> =
                            several.iter().map(|&h| BlockHeight::from_raw(h)).collect();
                        self.spender
                            .spend_coinbases_posting(miner, &heights, connecting, fee, bond)
                    }
                    (_, None) => unreachable!("only a post takes several coinbases"),
                }
            })
            .clone();
        self.building.extend(coinbases);
        tx
    }

    /// `listed` realised for the block connecting next: each
    /// [`Listed::Spend`] built ([`Self::spend`]), each [`Listed::Join`]
    /// built ([`Self::join`]), each [`Listed::Release`] built
    /// ([`Self::release`]).
    pub(in super::super) fn realise(&mut self, listed: &[Listed]) -> Vec<Transaction> {
        listed
            .iter()
            .map(|entry| match entry {
                Listed::Spend { fee } => self.spend(*fee),
                Listed::Join { slot } => self.join(*slot),
                Listed::Release { slot, bonded_total } => self.release(*slot, *bonded_total),
                Listed::JoinShards { slot, shards } => self.join_shards(*slot, shards),
            })
            .collect()
    }

    /// The candidate for the block connecting next on the committed
    /// `store`, listing `listed` realised ([`Self::realise`]) and carrying
    /// the root the store recorded going into its height
    /// ([`root_going_into`]) — for a test that connects a block by hand
    /// after [`connect_chain`] committed the chain. Stamped under the
    /// genesis rules; a chain whose rules are levered uses
    /// [`Self::next_under`].
    pub(in super::super) fn next(&mut self, store: &ChainStore, listed: &[Listed]) -> Candidate {
        self.next_under(store, listed, &RuleSet::GENESIS)
    }

    /// [`Self::next`] stamped under `rules`: the header version and the
    /// coinbase unlock window are that set's, and the block is judged
    /// under the same set. A harness chain's genesis is not endowed here;
    /// [`Self::next_candidate`] endows it.
    pub(in super::super) fn next_under(
        &mut self,
        store: &ChainStore,
        listed: &[Listed],
        rules: &RuleSet,
    ) -> Candidate {
        let height = self.height();
        let txs = self.realise(listed);
        let root = root_going_into(store, height.to_raw());
        let (previous, parent_timestamp) = self.parent_link();
        candidate_carrying(
            self.identity,
            rules,
            root,
            height,
            previous,
            parent_timestamp,
            txs,
        )
    }

    /// Judge the block connecting next under `rules`, listing `txs`
    /// (already realised). Endows genesis. Records the block on both trees.
    /// The caller connects the returned verdict (`batch.connect`).
    pub(in super::super) fn judge_listing<'b, 'id>(
        &mut self,
        view: &BatchView<'b, 'id>,
        rules: &RuleSet,
        txs: &[Transaction],
    ) -> Result<ChainValid<'id, BatchView<'b, 'id>>, StoreError> {
        self.judge_listing_with_memo(view, rules, txs, None)
    }

    /// [`Self::judge_listing`] with the connect loop's drawable memo.
    /// [`None`] is the store harness: every miss rebuilds. A connector
    /// passes the memo it holds across connects, pops and switches.
    pub(in super::super) fn judge_listing_with_memo<'b, 'id>(
        &mut self,
        view: &BatchView<'b, 'id>,
        rules: &RuleSet,
        txs: &[Transaction],
        memo: Option<&mut shekyl_chain_rules::DrawableMemo>,
    ) -> Result<ChainValid<'id, BatchView<'b, 'id>>, StoreError> {
        let cand = self.next_candidate(view, rules, txs.to_vec())?;
        let judged =
            super::connect_fixtures::judge_with_memo_as(self.identity, view, cand, rules, memo)?;
        self.record(judged.block().block(), txs);
        Ok(judged)
    }

    /// Judge `candidate`, a forged block, exactly as it was forged: nothing
    /// priced, nothing rebuilt, so the block the store connects is the one
    /// in the corpus or none. Records it. The chain carries regtest's
    /// identity, which every forged chain does. `forged_at` is the commit
    /// the corpus was forged at, named when a rule refuses the block.
    pub(in super::super) fn judge_as_built<'b, 'id>(
        &mut self,
        view: &BatchView<'b, 'id>,
        rules: &RuleSet,
        candidate: Candidate,
        forged_at: &str,
    ) -> Result<ChainValid<'id, BatchView<'b, 'id>>, StoreError> {
        assert_eq!(
            self.identity,
            Identity::Regtest,
            "a forged chain carries regtest's identity"
        );
        let height = self.height();
        let hash = candidate.block.hash();
        let listed = candidate.transactions.clone();
        let judged = match super::connect_fixtures::judge_as_built(
            self.identity,
            view,
            candidate,
            rules,
            None,
        )? {
            Ok(valid) => valid,
            Err(refused) => panic!(
                "forged block {} ({hash}), forged at {forged_at}, was refused: {refused}",
                height.to_raw()
            ),
        };
        self.record(judged.block().block(), &listed);
        Ok(judged)
    }

    /// The block on top: what a regtest candidate stamps its time after.
    fn parent(&self) -> &Block {
        &self
            .blocks
            .last()
            .expect("a regtest chain starts from its replayed genesis")
            .0
    }

    /// The previous hash a block built on this chain carries, and the
    /// parent timestamp a regtest stamp reads. A harness chain's stamp is
    /// absolute, so it has no parent clock; its empty tip is
    /// [`BlockHash::NULL`].
    fn parent_link(&self) -> (BlockHash, Option<u64>) {
        match self.identity {
            Identity::Harness => (self.tip(), None),
            Identity::Regtest => {
                let parent = self.parent();
                (parent.hash(), Some(parent.header.timestamp))
            }
        }
    }

    /// The candidate connecting next on this chain, listing `txs` and
    /// carrying the batch's root going into its height, unpriced (the
    /// judge prices it), stamped by [`candidate_carrying`] under `rules`.
    /// A harness chain's genesis is endowed ([`endow_genesis`]). For a
    /// test that edits the candidate before it judges it.
    pub(in super::super) fn next_candidate<'b, 'id>(
        &self,
        view: &BatchView<'b, 'id>,
        rules: &RuleSet,
        txs: Vec<Transaction>,
    ) -> Result<Candidate, StoreError> {
        let height = self.height();
        let root = batch_root_going_into(view, height.to_raw())?;
        let (previous, parent_timestamp) = self.parent_link();
        let mut cand = candidate_carrying(
            self.identity,
            rules,
            root,
            height,
            previous,
            parent_timestamp,
            txs,
        );
        if self.identity == Identity::Harness && height == BlockHeight::ZERO {
            endow_genesis(&mut cand);
        }
        Ok(cand)
    }

    /// [`Self::judge_listing_with_memo`] for a block carrying a bundle
    /// section: `refs` as its references, under the root they make, and
    /// `bodies` as their bodies in section order. `validate` admits them
    /// (CEN-J29 through J37) and the verdict carries what it admitted.
    pub(in super::super) fn judge_listing_with_section<'b, 'id>(
        &mut self,
        view: &BatchView<'b, 'id>,
        rules: &RuleSet,
        txs: &[Transaction],
        memo: Option<&mut shekyl_chain_rules::DrawableMemo>,
        refs: &[shekyl_archival_retention::BundleRef],
        bodies: Vec<shekyl_archival_retention::BundleBody>,
    ) -> Result<ChainValid<'id, BatchView<'b, 'id>>, StoreError> {
        let mut cand = self.next_candidate(view, rules, txs.to_vec())?;
        let root = shekyl_archival_retention::section_root(refs).expect("a countable section");
        cand.block.header.section_root = shekyl_types::SectionRoot::from_bytes(root);
        let section = shekyl_types::archival::BundleReferences::new(
            refs.iter()
                .map(shekyl_archival_retention::BundleRef::encode)
                .collect(),
        )
        .expect("a non-empty section");
        let cand = cand
            .with_bundle_references(Some(section))
            .with_bundle_bodies(bodies);
        let judged =
            super::connect_fixtures::judge_with_memo_as(self.identity, view, cand, rules, memo)?;
        self.record(judged.block().block(), txs);
        Ok(judged)
    }

    /// Judge an empty block connecting next under `rules`, for a fixture
    /// that built a corrupt state on purpose: the validator's [`Corrupt`]
    /// comes back as a value. Records nothing — the block does not connect.
    pub(in super::super) fn judge_empty_or_corrupt<'b, 'id>(
        &self,
        view: &BatchView<'b, 'id>,
        rules: &RuleSet,
    ) -> Result<Result<ChainValid<'id, BatchView<'b, 'id>>, Corrupt>, StoreError> {
        let cand = self.next_candidate(view, rules, Vec::new())?;
        judge_or_corrupt_as(self.identity, view, cand, rules)
    }

    /// Record `block`, connected listing `listed`, on both trees — holding
    /// them to one root — and mark the coinbases its inputs spent.
    ///
    /// Every listed image is looked up in the held-coinbase map. The
    /// reservation in `building` is not a second way to decide what the
    /// block spent: a replayed forged block built no spend here, and its
    /// listed image is the same fact.
    pub(in super::super) fn record(&mut self, block: &Block, listed: &[Transaction]) {
        self.spender
            .push_agreeing(&Linked::new(block, listed), block.header.curve_tree_root);
        self.hashes.push(block.hash());
        let images: Vec<[u8; 32]> = listed.iter().flat_map(key_images).collect();
        if !images.is_empty() {
            self.note_held_coinbases();
        }
        let mut took = Vec::new();
        for key_image in &images {
            let image = KeyImage::from_canonical_bytes(*key_image);
            if let Some(coinbase) = self.held_coinbases.height_of(image) {
                self.spent.insert(coinbase.to_raw());
                took.push(coinbase.to_raw());
            }
        }
        self.spent_at.push(took);
        self.images.push(images);
        self.blocks.push((block.clone(), listed.to_vec()));
        // A spend built for this block and not listed was not spent.
        self.building.clear();
    }

    /// The key image the replay noted for block `height`'s coinbase, when
    /// the harness miner holds it. This reads the map [`Self::record`]
    /// filled; it does not open the coinbase again.
    pub(in super::super) fn coinbase_key_image(&self, height: BlockHeight) -> Option<KeyImage> {
        self.held_coinbases.image_at(height)
    }

    /// Note every coinbase matured for the block connecting next. A listed
    /// spend of the block just recorded can name any of them, and the one
    /// that matures for the next block is what a test reads back.
    fn note_held_coinbases(&mut self) {
        let Some(through) = self.height().to_raw().checked_sub(FIRST_SPEND_HEIGHT) else {
            return;
        };
        let through = BlockHeight::from_raw(through);
        let wallet = MinerWallet::harness();
        while self.held_coinbases.next() <= through {
            let height = self.held_coinbases.next();
            let opened = self.spender.coinbase_key_image(wallet, height);
            self.held_coinbases.note(height, opened);
        }
    }
}

impl Grown {
    /// The block connected at `height`, as judged.
    pub(in super::super) fn block(&self, height: BlockHeight) -> &Block {
        &self.blocks[at(height)].0
    }

    /// The tip popped, as the store's `pop` leaves the chain: its hash,
    /// its images and the coinbases it spent are forgotten, and the
    /// wallet-side tree is rebuilt over the blocks that remain (the
    /// client only grows). A spend built after this is for the popped
    /// height again, of a coinbase the remaining chain has not spent.
    pub(in super::super) fn pop(&mut self) {
        self.blocks.pop().expect("a block to pop");
        self.hashes.pop();
        // The popped block's coinbase goes with it; a block mined at that
        // height again pays another. The images of the blocks that remain
        // stay: the spender is rebuilt over those same blocks.
        self.held_coinbases.truncate_to(self.height());
        self.images.pop();
        for coinbase in self.spent_at.pop().expect("a block to pop") {
            self.spent.remove(&coinbase);
        }
        self.building.clear();
        let linked: Vec<Linked<'_>> = self
            .blocks
            .iter()
            .map(|(block, listed)| Linked::new(block, listed))
            .collect();
        self.spender = Spender::on(self.identity.network_id(), &linked);
    }
}

/// Price a genesis candidate's coinbase at [`genesis_endowment`] with the
/// wallet's [`repay`] — amount, commitment, ciphertext and leaf record
/// together — so it is a coinbase the miner's scan recovers and a spend can
/// be built over.
///
/// Pays the harness miner. Only a harness chain endows genesis; a regtest
/// chain's block 0 is the table genesis, already priced.
pub(in super::super) fn endow_genesis(genesis: &mut Candidate) {
    assert_eq!(genesis.block.number(), Some(0), "only genesis is endowed");
    assert!(
        repay(
            &mut genesis.block.miner_transaction,
            MinerWallet::harness().recipient(),
            genesis_endowment(),
        ),
        "the fixture's genesis coinbase is one `repay` prices"
    );
}

/// The chain record over blocks a test connected by hand — each **as
/// judged**, with the bodies it listed — for a test that drives `connect`
/// itself and then needs a spend built over the chain it connected
/// ([`Grown::spend`]). Every block is held to the root check
/// [`Grown::record`] makes.
pub(in super::super) fn grown_over<'a>(
    blocks: impl IntoIterator<Item = (&'a Block, &'a [Transaction])>,
) -> Grown {
    let mut grown = Grown::new();
    for (block, listed) in blocks {
        grown.record(block, listed);
    }
    grown
}

/// The key images a transaction's inputs carry — what a block's digest and
/// the spent-image rows record ([`Grown`] builds the spends, so a test
/// reads the images off the connected bodies rather than naming them).
pub(in super::super) fn key_images(tx: &Transaction) -> Vec<[u8; 32]> {
    tx.prefix
        .inputs
        .iter()
        .filter_map(|input| match input {
            Input::ToKey { key_image, .. } => Some(*key_image),
            _ => None,
        })
        .collect()
}

/// Output `vout` of `tx` as the store records it — its one-time key and
/// its commitment (from the ct base, `Null` or `Fcmp`) — for a test that
/// reads an output back by global index and must know what the connected
/// transaction, not a named point, put there.
pub(in super::super) fn output_of(tx: &Transaction, vout: usize) -> ([u8; 32], [u8; 32]) {
    let key = tx.prefix.outputs[vout].key;
    let commitment = match &tx.ct {
        Ct::Null(base) | Ct::Fcmp { base, .. } => base.commitments[vout],
    };
    (key, commitment)
}

/// What determines a memoised spend ([`Grown::spend_posting`]).
///
/// The reference block's hash commits to every block through the reference
/// — the spent coinbase, its amount and the tree the path is read from.
/// The bond wire bytes name the post's keys, holdings and endpoint, so two
/// personas' joins over one coinbase differ. A stale hit cannot pass
/// silently: a proof over another chain fails CEN-I15 at judge.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ProvedKey {
    reference: BlockHash,
    coinbases: Vec<u64>,
    connecting: u64,
    fee: u64,
    bond_wire: Option<Vec<u8>>,
}

/// Spends proved in this process, keyed by [`ProvedKey`].
static PROVED: Mutex<BTreeMap<ProvedKey, Transaction>> = Mutex::new(BTreeMap::new());

/// Connect `listed` as consecutive blocks from genesis in one batch —
/// `connect` is handed nothing but the verdict since E6 slice 7 wave B;
/// everything `block_info` and the burn fold record is the validator's over
/// the chain the fixture built. Each block's listing is realised as the
/// chain stands at its height ([`Grown::realise`]: spends built, bodies
/// anchored), and every header carries the root the store recorded going
/// into its height ([`batch_root_going_into`], the derived root of the
/// previous connect — CEN-B5), so a caller lists [`spend`]s and the
/// reference, the proof and the root are written where they are known.
/// Genesis is **endowed** ([`genesis_endowment`]): a coinbase built by
/// `candidate_over` pays zero, genesis's stands as built (CEN-F11), and a
/// zero-amount coinbase is not an input a spend can be signed over — so
/// without the endowment the chain's first matured coinbase, the one
/// [`FIRST_SPEND_HEIGHT`] is derived from, could never be spent.
/// Returns the chain, with each block's hash in `hashes`.
pub(in super::super) fn connect_chain(store: &ChainStore, listed: &[Vec<Listed>]) -> Grown {
    connect_chain_anchored(store, listed).0
}

/// A genesis coinbase amount large enough for CEN-F17's burn to register.
/// The burn is `fees × base_rate × √(volume / baseline) × (supply /
/// asymptote)`, and on a fixture chain the supply is a few blocks'
/// rewards against an asymptote of `2³²` coins — a ratio that rounds to
/// zero in the fixed point, so a fee-bearing body on such a chain destroys
/// nothing. Genesis pays what it is configured to (CEN-F11), so the
/// fixture endows it: a quarter of the asymptote, well under it (F13's
/// curve still prices every later height) and enough for a one-coin fee to
/// destroy a visible amount. The same endowment is what makes genesis's
/// coinbase spendable at all ([`connect_chain`]).
fn genesis_endowment() -> u64 {
    shekyl_economics::economic_params().emission_curve_asymptote / 4
}

/// [`connect_chain`], also returning the burn the verdict derived for each
/// block (CEN-F17 / G11's `actually_destroyed` — what `connect` wrote as
/// `block_burn[h]` and folded into `total_burned`). A test of the burn
/// rows lists [`spend_paying`] spends here and reads the expected fold off
/// the verdicts, never off a planted figure.
pub(in super::super) fn connect_chain_burning(
    store: &ChainStore,
    listed: &[Vec<Listed>],
) -> (Grown, Vec<AtomicUnits>) {
    let (grown, _, burns) = connect_listing(store, listed);
    (grown, burns)
}

/// [`connect_chain`], also returning the listed transactions **as
/// connected** — the spends built, the bodies anchored — for a test that
/// then reads them back by hash.
pub(in super::super) fn connect_chain_anchored(
    store: &ChainStore,
    listed: &[Vec<Listed>],
) -> (Grown, Vec<Vec<Transaction>>) {
    let (grown, connected, _) = connect_listing(store, listed);
    (grown, connected)
}

/// The one connect loop behind the `connect_chain*` fixtures: the chain,
/// each block's bodies as connected, and each block's derived burn.
fn connect_listing(
    store: &ChainStore,
    listed: &[Vec<Listed>],
) -> (Grown, Vec<Vec<Transaction>>, Vec<AtomicUnits>) {
    let mut grown = Grown::new();
    let mut connected: Vec<Vec<Transaction>> = Vec::new();
    let mut burns: Vec<AtomicUnits> = Vec::new();
    let out: Result<(), TestErr> = store.write(|batch| {
        let view = batch.chain_view();
        for entries in listed {
            let txs = grown.realise(entries);
            // The identity is the priced block's (`judge_under` docs), so
            // `judge_listing` records the block as judged, not as built.
            let judged = grown.judge_listing(&view, &RuleSet::GENESIS, &txs)?;
            connected.push(txs);
            burns.push(judged.block().emission().burned());
            batch.connect(judged, RuleSet::GENESIS)?;
        }
        Ok(())
    });
    out.expect("chain connects");
    (grown, connected, burns)
}
