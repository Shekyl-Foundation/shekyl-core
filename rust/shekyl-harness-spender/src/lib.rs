// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The harness's spending side: a wallet-side curve tree over a chain of
//! mined blocks, and a real spend of any coinbase (or watched output) in
//! it — the object CEN-I15 judges (DRS-E3 commit 7,
//! `DRS_E3_CURVE_WRITER.md` §2.3; CHAIN_RULES_SLICE_6.md §5 row 6).
//!
//! # Why a crate
//!
//! This was the ingest's `scenario_spend.rs`. The store's tests need the
//! same object — a spend of a fixture block's coinbase that a real prover
//! made, so the rules crate's CEN-I13/I15 Spend-class rows can be flipped
//! to `implemented` over transactions that verify rather than fillers that
//! are skipped — and the store cannot dev-depend on the ingest, which
//! depends on the store. The producer lives in its own crate that both
//! dev-depend on. It is wallet-side only: it depends on
//! [`shekyl_harness_wallet`] (the identities and the coinbase composition
//! the rules harness also reaches) and on the production wallet stack, and
//! never on the ingest, the store, or the block template.
//!
//! # The second-oracle property
//!
//! A membership proof is valid only against the tree it was made in, so a
//! spend needs a path through the tree the **store** grew. This crate
//! takes it from the **wallet-side** tree instead — [`shekyl_curve_tree`]'s
//! `CurveTreeClient`, the proving store DRS-D3c owns — fed the same blocks
//! the chain connected, in order ([`Spender::push`]). The daemon-side
//! writer and the wallet-side client are two Rust producers of one tree
//! over one sequence of blocks, and [`Spender::root_at`] against the
//! store's `root_at` holds them equal at every height a test asks. If the
//! path were assembled from the store's own rows the spend would prove
//! nothing about the wallet side; if the client's tree diverged from the
//! store's, the spend would not verify against the header's root — CEN-I15
//! is exactly the rule that would refuse it, which is the point of
//! building the object here rather than planting a root a fixture read
//! back (slice 6 §5.3).
//!
//! What is real: the miner's keys and the coinbase that paid them (`0x06`
//! KEM ciphertext, `0x07` leaf entry), recovered by the production scanner
//! (`recover_combined_ss`, `scan_output`, `compute_output_key_image`); the
//! path (`assemble_paths`); the signature and the wire bytes (`open_spend`,
//! over proofs from `sign_transaction_with_terms`). Nothing is a filler
//! point or a conforming blob.
//!
//! A spend can pay a [`Recipient`] other than the miner — a persona's base
//! address — and the tree can be told to watch ([`Spender::own`]) for
//! listed outputs so that, once a block carrying them is pushed,
//! [`Spender::owned_input`] sources them for any [`Owner`] holding the
//! matching secrets. That is what an emission claim spends: a backing
//! output and a fee output paid to the persona by an earlier spend of the
//! miner's coinbase.
//!
//! # What a mined block is
//!
//! [`MinedBlock`] names what the tree reads off a connected block: its
//! height, its hash, its miner transaction and its listed bodies. The
//! ingest's `Mined` implements it; a store test implements it over the
//! candidate it connected. The spender is not told what produced the
//! block.

#![forbid(unsafe_code)]

pub mod bond;
mod draw;
#[cfg(feature = "seeded-rng")]
mod drawn;
pub mod persona;
mod spender;

use shekyl_chain_rules::{RuleSet, REFERENCE_BLOCK_MIN_AGE};
use shekyl_curve_tree::REF_ANCHOR_AGE;
use shekyl_types::{BlockCount, BlockHash, BlockHeight};
use shekyl_wire::{Block, Input, Transaction};

pub use bond::PostedBond;
#[cfg(feature = "seeded-rng")]
pub use draw::{SpendPlan, SpendSeeds};
#[cfg(feature = "seeded-rng")]
pub use drawn::Drawn;
pub use persona::{complete_tree, shard_set, Persona};
pub use shekyl_chain_rules::newest_admissible_reference;
pub use shekyl_harness_wallet::{MinerWallet, Owner, Recipient};
pub use spender::{Sourced, Spender};

/// A connected block as the wallet-side tree reads it.
pub trait MinedBlock {
    /// The height the block connected at.
    fn height(&self) -> BlockHeight;
    /// The block's identity — the reference block's hash when a spend
    /// anchors at this height.
    fn hash(&self) -> BlockHash;
    /// The miner transaction, the block's first.
    fn miner_transaction(&self) -> &Transaction;
    /// The listed bodies, in the order the block names them.
    fn listed(&self) -> &[Transaction];
}

/// A connected block and the bodies it listed, as [`MinedBlock`].
///
/// The store's `Grown` and the ingest's `Growing` both feed the wallet-side
/// tree through this adapter, so the two chains read height off the coinbase
/// the same way.
pub struct Linked<'a> {
    block: &'a Block,
    listed: &'a [Transaction],
}

impl<'a> Linked<'a> {
    /// `block` connected listing `listed`.
    #[must_use]
    pub fn new(block: &'a Block, listed: &'a [Transaction]) -> Self {
        Self { block, listed }
    }
}

impl MinedBlock for Linked<'_> {
    fn height(&self) -> BlockHeight {
        match self.block.miner_transaction.prefix.inputs.first() {
            Some(Input::Gen(height)) => BlockHeight::from_raw(*height),
            _ => panic!("a fixture block's coinbase opens with Input::Gen"),
        }
    }

    fn hash(&self) -> BlockHash {
        self.block.hash()
    }

    fn miner_transaction(&self) -> &Transaction {
        &self.block.miner_transaction
    }

    fn listed(&self) -> &[Transaction] {
        self.listed
    }
}

/// Blocks after a coinbase's height before a spend of it can connect —
/// the unlock window, one, and [`REFERENCE_BLOCK_MIN_AGE`].
///
/// A coinbase mined at `h` is locked to `h + W` (`W` the rule set's
/// `mined_money_unlock_window`; the fixture and the template both set
/// `unlock_time` so). It unlocks when the block at `h + W` connects and
/// enters the tree with that block's drain, so the first root that holds
/// it is the state going into `h + W + 1`. A spend connecting at `c`
/// anchors at the newest reference CEN-I11 admits,
/// [`newest_admissible_reference`]`(c) = c − MIN_AGE`, whose root must
/// hold the leaf: `c − MIN_AGE ≥ h + W + 1`, so `c ≥ h + W + 1 + MIN_AGE`.
///
/// Not the rule set's `tx_spendable_age`: that is the age a **listed**
/// transaction's outputs wait, and a coinbase's wait is its unlock
/// window. The earlier driver added the two and connected at 71, five
/// blocks later than the first admissible height; the margin had no
/// reason written, which is how a number gets copied.
///
/// `const`, so a fixture can derive a `const` first spending height from
/// it rather than pin the figure beside a comment that re-derives it.
#[must_use]
pub const fn coinbase_maturity(rules: &RuleSet) -> BlockCount {
    match rules
        .mined_money_unlock_window()
        .checked_add(BlockCount::ONE)
    {
        Some(unlocked) => match unlocked.checked_add(REFERENCE_BLOCK_MIN_AGE) {
            Some(matured) => matured,
            None => panic!("an unlock window is a small span"),
        },
        None => panic!("an unlock window is a small span"),
    }
}

/// The first height that can spend block 0's coinbase against a root that
/// holds it: [`coinbase_maturity`] measured from genesis.
#[must_use]
pub const fn first_spending_height(rules: &RuleSet) -> BlockHeight {
    match BlockHeight::ZERO.checked_add(coinbase_maturity(rules)) {
        Some(first) => first,
        None => panic!("an unlock window is a small span"),
    }
}

/// The block a wallet's spend connecting at `connecting` anchors at: the
/// wallet builds it at the tip below and takes the canonical offset from
/// there ([`shekyl_curve_tree::select_reference_height`]). `None` where the
/// chain is too short for a wallet to anchor.
///
/// [`newest_admissible_reference`] is the newest the rules admit, two blocks
/// above; a rule's test sits on that boundary, and a chain standing in for
/// one wallets made uses this.
#[must_use]
pub fn wallet_reference(connecting: BlockHeight) -> Option<BlockHeight> {
    shekyl_curve_tree::select_reference_height(connecting.checked_sub_count(BlockCount::ONE)?)
}

/// Blocks after a coinbase's height before a wallet's spend of it can
/// connect: [`coinbase_maturity`] with the reference at
/// [`wallet_reference`].
#[must_use]
pub const fn wallet_coinbase_maturity(rules: &RuleSet) -> BlockCount {
    // The reference sits the anchor age below the tip, which is one below
    // the block that lists the spend.
    let (Some(unlocked), Some(age)) = (
        rules
            .mined_money_unlock_window()
            .checked_add(BlockCount::ONE),
        REF_ANCHOR_AGE.checked_add(BlockCount::ONE),
    ) else {
        panic!("an unlock window is a small span")
    };
    match unlocked.checked_add(age) {
        Some(matured) => matured,
        None => panic!("an unlock window is a small span"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first block that can list a wallet's spend of a coinbase anchors
    /// at the first root holding its leaf; one block earlier, below it.
    #[test]
    fn a_wallets_first_spend_of_a_coinbase_anchors_at_the_first_root_that_holds_it() {
        let rules = &RuleSet::GENESIS;
        let first = BlockHeight::ZERO + wallet_coinbase_maturity(rules);
        let holds = rules.mined_money_unlock_window().to_raw() + 1;
        assert_eq!(wallet_reference(first).expect("anchors").to_raw(), holds);
        let earlier = first
            .checked_sub_count(BlockCount::ONE)
            .expect("above genesis");
        assert_eq!(
            wallet_reference(earlier).expect("anchors").to_raw(),
            holds - 1
        );
        assert!(wallet_reference(first) < newest_admissible_reference(first));
    }

    #[test]
    fn the_first_spending_height_is_the_window_one_and_the_reference_age() {
        let rules = &RuleSet::GENESIS;
        let first = first_spending_height(rules);
        // The newest reference the first spending height admits is the
        // first root that holds block 0's coinbase: the state going into
        // the block after the one that unlocked it.
        let reference = newest_admissible_reference(first).expect("admits a reference");
        assert_eq!(
            reference.to_raw(),
            rules.mined_money_unlock_window().to_raw() + 1
        );
        // One block earlier, the reference is the unlocking block itself,
        // whose root predates the leaf.
        let earlier = first
            .checked_sub_count(BlockCount::ONE)
            .expect("above genesis");
        assert_eq!(
            newest_admissible_reference(earlier)
                .expect("admits a reference")
                .to_raw(),
            rules.mined_money_unlock_window().to_raw()
        );
    }
}
