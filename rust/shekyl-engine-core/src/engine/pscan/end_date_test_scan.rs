// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A saved staking scan for tests, and its evidence through the one
//! constructor, [`StakeScan::from_saved`]. No test builds the evidence any
//! other way, so every test judges what a saved scan would show.

use shekyl_engine_state::pscan_cursor::{ArchivalFold, PScanCursor};
use std::collections::BTreeMap;

use shekyl_engine_state::pscan_state::{
    BondPostRecord, MintLineageOutput, PFundingOutputRecord, PScanState,
};
use shekyl_types::{
    BlockHash, BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, SettlementEpoch, TxHash,
};
use shekyl_units::AtomicUnits;

use super::StakeScan;
use crate::engine::refresh::LedgerSnapshot;

/// A saved scan under construction.
#[derive(Clone, Debug)]
pub(crate) struct SavedScan {
    through: Option<BlockHeight>,
    coins: Vec<PFundingOutputRecord>,
    matches: Vec<BondPostRecord>,
    releases: BTreeMap<PCanonicalId, SettlementEpoch>,
    /// The hash the scan holds for its frontier's block.
    hash: [u8; 32],
}

/// A saved scan that has verified every block up to `through`, inclusive.
pub(crate) fn scanned_through(through: u64) -> SavedScan {
    SavedScan {
        through: Some(BlockHeight::from_raw(through)),
        coins: Vec::new(),
        matches: Vec::new(),
        releases: BTreeMap::new(),
        hash: [0; 32],
    }
}

/// The blocks [`final_ledger`] puts on top of a scan's last block: the
/// deepest reorg depth a test session runs, the test sources' 17
/// (`owner_test_world::TestSources`), which covers the default's 10.
const BURIED: u64 = 17;

/// The wallet's own chain in which a scan through `through` is final at
/// every reorg depth a test session runs, so a retirement judged on that
/// scan goes ahead: the ledger is synced [`BURIED`] past `through`, and its
/// window holds every block from `through` up, hashed zero as a scan built
/// here holds its frontier's.
pub(crate) fn final_ledger(through: u64) -> LedgerSnapshot {
    ledger_over(through, [0; 32], BURIED)
}

/// A ledger synced `above` blocks past `through`, whose window holds the
/// blocks from `through` up, each hashed `hash`.
pub(crate) fn ledger_over(through: u64, hash: [u8; 32], above: u64) -> LedgerSnapshot {
    let tip = through + above;
    LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(tip)),
        reorg_blocks: shekyl_engine_state::ReorgBlocks {
            blocks: (through..=tip)
                .map(|height| (BlockHeight::from_raw(height), BlockHash::from_bytes(hash)))
                .collect(),
        },
    }
}

/// A saved scan that has verified no block: its frontier is zero.
pub(crate) fn scanned_nothing() -> SavedScan {
    SavedScan {
        through: None,
        coins: Vec::new(),
        matches: Vec::new(),
        releases: BTreeMap::new(),
        hash: [0; 32],
    }
}

impl SavedScan {
    /// An unspent output anyone sent to the persona at `slot`: a plan's
    /// funding, or a stray coin.
    pub(crate) fn coin(self, gindex: u64, slot: PSlot, amount: u64) -> Self {
        self.output(gindex, slot, amount, MintLineageOutput::ExternalTransfer)
    }

    /// One of the persona at `slot`'s own unspent outputs: a coin of its
    /// pair.
    pub(crate) fn own_coin(self, gindex: u64, slot: PSlot, amount: u64) -> Self {
        self.output(gindex, slot, amount, MintLineageOutput::EmissionReward)
    }

    /// The persona at `slot`'s own unspent outputs, one unit each.
    pub(crate) fn own_coins(self, gindexes: &[u64], slot: PSlot) -> Self {
        gindexes
            .iter()
            .fold(self, |scan, gindex| scan.own_coin(*gindex, slot, 1))
    }

    /// An unspent output `tx` paid the persona at `slot` in block
    /// `height`, spendable from `spendable`: a plan's funding, with the
    /// heights its due is judged from.
    pub(crate) fn paid(
        mut self,
        gindex: u64,
        slot: PSlot,
        tx: TxHash,
        height: u64,
        spendable: u64,
    ) -> Self {
        self = self.output(gindex, slot, 1_000, MintLineageOutput::ExternalTransfer);
        let coin = self.coins.last_mut().expect("just pushed");
        coin.tx_hash = tx;
        coin.height = BlockHeight::from_raw(height);
        coin.spendable_height = BlockHeight::from_raw(spendable);
        self
    }

    fn output(mut self, gindex: u64, slot: PSlot, amount: u64, lineage: MintLineageOutput) -> Self {
        self.coins.push(PFundingOutputRecord {
            p_slot: slot,
            tx_hash: TxHash::from_bytes([0xF7; 32]),
            index_in_transaction: 0,
            gindex: GlobalOutputIndex::from_raw(gindex),
            output_key: [0; 32],
            commitment: [0; 32],
            ciphertext_x25519: [0; 32],
            ciphertext_ml_kem: Vec::new(),
            amount: AtomicUnits::from_raw(amount),
            height: BlockHeight::from_raw(1),
            epoch: SettlementEpoch::from_raw(1),
            lineage,
            spendable_height: BlockHeight::from_raw(2),
        });
        self
    }

    /// Unspent outputs of the persona at `slot`, one unit each.
    pub(crate) fn coins(self, gindexes: &[u64], slot: PSlot) -> Self {
        gindexes
            .iter()
            .fold(self, |scan, gindex| scan.coin(*gindex, slot, 1))
    }

    /// A JoinMarket post of `persona` the scan matched.
    pub(crate) fn confirmed(mut self, persona: PCanonicalId) -> Self {
        self.matches.push(BondPostRecord {
            height: BlockHeight::from_raw(1),
            p_canonical_id: persona,
            post_kind: shekyl_wire::transaction::BOND_POST_KIND_JOINMARKET,
            bonded_total: AtomicUnits::from_raw(crate::ARCHIVAL_BOND_FLOOR_ATOMIC),
        });
        self
    }

    /// A `Release` of `persona` the scan matched.
    pub(crate) fn released(mut self, persona: PCanonicalId) -> Self {
        self.releases.insert(persona, SettlementEpoch::from_raw(1));
        self
    }

    /// The saved state: its frontier is exclusive, one past `through`.
    pub(crate) fn state(&self) -> PScanState {
        let next = self.through.map_or(BlockHeight::from_raw(0), |through| {
            BlockHeight::from_raw(through.to_raw() + 1)
        });
        PScanState::new(
            PScanCursor::at(next, self.hash, ArchivalFold::genesis()),
            Default::default(),
            self.releases.clone(),
            self.matches.clone(),
            self.coins.clone(),
            Vec::new(),
            Default::default(),
        )
    }

    /// The scan's frontier block hashed `b` in every byte, where a test
    /// tells two chains apart; a scan built without this holds zeros.
    pub(crate) fn hashed(mut self, b: u8) -> Self {
        self.hash = [b; 32];
        self
    }

    /// The wallet's own chain in which this scan's frontier is final
    /// ([`final_ledger`]), its block hashed as the scan holds it. A scan
    /// that has verified nothing gives the empty ledger.
    pub(crate) fn ledger(&self) -> LedgerSnapshot {
        self.through
            .map_or_else(LedgerSnapshot::default, |through| {
                ledger_over(through.to_raw(), self.hash, BURIED)
            })
    }

    /// The evidence, through the one constructor.
    pub(crate) fn evidence(&self) -> StakeScan {
        StakeScan::from_saved(Some(&self.state()))
    }
}

/// The evidence of a saved scan through `through` holding `live` (one unit
/// each, slot 0) and the JoinMarket matches of `confirmed`.
pub(crate) fn scan_of(
    through: u64,
    live: &std::collections::BTreeSet<GlobalOutputIndex>,
    confirmed: &std::collections::BTreeSet<PCanonicalId>,
) -> StakeScan {
    let scan = live.iter().fold(scanned_through(through), |scan, gindex| {
        scan.coin(gindex.to_raw(), PSlot::from_raw(0), 1)
    });
    confirmed
        .iter()
        .fold(scan, |scan, persona| scan.confirmed(*persona))
        .evidence()
}
