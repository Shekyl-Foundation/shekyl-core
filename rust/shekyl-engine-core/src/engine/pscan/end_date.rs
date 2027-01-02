// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The end-date judge and the release's engine half
//! (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q1, WR-Q3, WR-Q4; the amendment
//! `ARCHIVAL_BOND_POST_DELAY.md` BD-Q3 Rule 2).
//!
//! A pending record's end date is `reference_height +
//! FCMP_REFERENCE_BLOCK_MAX_AGE`, inclusive: past it no block on any chain
//! can include the transaction.
//!
//! One judge decides where a record stands (Rick, 2026-12-31: "one
//! end-date judge, not a confirming patch"). Its evidence is one value,
//! [`StakeScan`], built by one constructor from the saved staking scan;
//! its only clock is that scan's frontier. The release, the held query,
//! the owner's end-date and settlement events, the integrity alarm, and
//! the read all ask it. No function judges an end date by another clock:
//! the wallet ledger is ahead of the scan, and judged by the ledger a
//! drain mined before its end date read expired while the scan had not
//! reached the block that mined it (alpha.13).
//!
//! A dispatched send ends on the same date (Rick, 2026-12-07), once it is
//! final on the wallet's own chain: [`send_end_rule`] gives the send journal
//! the pinned limit, so the sentinel below covers sends too.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{
    end_date, every_reserved_spent, Judge, Judged, LiveFunding, OutcomeKind, RecordKind,
    TerminalCause, Verdict,
};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::SendEndRule;
use shekyl_types::{
    BlockCount, BlockHash, BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};
use shekyl_units::AtomicUnits;

use crate::engine::daemon::synced_chain_facts::ChainAnchor;

/// The consensus reference age limit, `FCMP_REFERENCE_BLOCK_MAX_AGE`, as the
/// span a pending record's end date is computed with
/// ([`end_date`]`(reference_height, REFERENCE_MAX_AGE)`, WR-Q3).
///
/// **The end date assumes this limit never rises** (WR-Q3's invariant). A
/// record is signed under the limit in force then and its end date computed
/// under the limit read now. Raise the limit and a stored record's end date
/// comes out too early: the wallet would release it, and the phantom-slot
/// cleanup (`stake_persist.rs`) could then drop a bond that can still land,
/// for good. Lowering it only holds funds longer. The sentinel below fails
/// the build if the limit moves, so this module is revisited with it; if the
/// limit ever becomes per-era, store the limit in force at signing beside
/// `reference_height` (rule 21).
pub(crate) const REFERENCE_MAX_AGE: BlockCount =
    BlockCount::from_raw(crate::consensus_constants::FCMP_REFERENCE_BLOCK_MAX_AGE);

const _: () = assert!(
    crate::consensus_constants::FCMP_REFERENCE_BLOCK_MAX_AGE == 100,
    "FCMP_REFERENCE_BLOCK_MAX_AGE moved: a pending record's end date assumes the limit \
     never rises (WALLET_RPC_STAKING_OUTCOMES.md WR-Q3). A raised limit releases records \
     whose transaction can still land; revisit the end-date release before updating this"
);

/// When a dispatched send ends in a session whose reorg depth is
/// `max_reorg_depth` (`WalletSafetyConstants::max_reorg_depth`, or the
/// session override that raises it): its end date under
/// [`REFERENCE_MAX_AGE`], final once the wallet has synced that depth past
/// it ([`SendEndRule`]).
pub(crate) const fn send_end_rule(max_reorg_depth: BlockCount) -> SendEndRule {
    SendEndRule {
        max_age: REFERENCE_MAX_AGE,
        max_reorg_depth,
    }
}

/// One of a persona's unspent funding outputs, as the saved scan holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Coin {
    /// The persona's slot.
    pub(crate) slot: PSlot,
    /// What the output holds.
    pub(crate) amount: AtomicUnits,
    /// Whether it is the persona's own coin: its bond's change or a
    /// reward, a coin of its pair. A coin anyone else sent is not, and no
    /// persona transaction spends it (`MARKET_STAKE_ENTRY.md` SL-D13,
    /// condition 3).
    pub(crate) own: bool,
    /// The transaction that paid it: a plan takes up only the outputs its
    /// own funding send paid.
    pub(crate) tx_hash: TxHash,
    /// The block it is in.
    pub(crate) height: BlockHeight,
    /// The first height it can be spent at.
    pub(crate) spendable_height: BlockHeight,
}

impl Coin {
    /// Where the output is, as a plan's due reads it.
    pub(crate) fn place(&self) -> super::super::bond_plan::FundingPlace {
        super::super::bond_plan::FundingPlace {
            p_slot: self.slot,
            tx_hash: self.tx_hash,
            height: self.height,
            spendable_height: self.spendable_height,
        }
    }
}

/// What the saved staking scan shows, as one value: how far it has
/// verified, every persona's unspent funding output with its slot, amount,
/// paying transaction and heights, the personas whose JoinMarket post it has
/// confirmed, and the personas whose release it matched. It is the owner's
/// tick's scan evidence: observations, never a lifecycle judgment (Rick,
/// 2027-01-01). The scan's retired records are not chain evidence and are
/// not here: they record retirements the owner ordered (`Tick::retired`).
///
/// Built only by [`Self::from_saved`]. The owner's tick carries it; the
/// release, the held query and alarm, and the read judge from it.
///
/// No frontier means no evidence: there is no saved scan, or it has not
/// verified a block. Then an output's absence is not a spend, no end date
/// has been reached, and what a record holds cannot be read.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct StakeScan {
    /// The last block the scan has verified, inclusive, with the hash the
    /// scan recomputed for it: the block its evidence stands on. The owner
    /// judges that block against the wallet's own chain before it retires a
    /// persona on this evidence (`STAKE_LIFECYCLE.md` §6.0, "Retirement").
    frontier: Option<ChainAnchor>,
    /// Every unspent funding output, by global index.
    coins: BTreeMap<GlobalOutputIndex, Coin>,
    /// Personas whose JoinMarket post the scan matched.
    confirmed: BTreeSet<PCanonicalId>,
    /// Personas whose `Release` the scan matched (`P10` to `P11`).
    released: BTreeSet<PCanonicalId>,
}

impl std::fmt::Debug for StakeScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StakeScan")
            .field("frontier", &self.frontier)
            .field("coins", &self.coins.len())
            .field("confirmed", &self.confirmed.len())
            .field("released", &self.released.len())
            .finish()
    }
}

impl StakeScan {
    /// The evidence of the saved scan `saved`, or none without one.
    ///
    /// The saved frontier is exclusive: the scan has verified every block
    /// below it. The evidence's frontier is inclusive, one below, so it
    /// compares directly with an inclusive end date. A saved frontier of
    /// zero has verified nothing and is no evidence.
    pub(crate) fn from_saved(saved: Option<&PScanState>) -> Self {
        let Some(saved) = saved else {
            return Self::default();
        };
        let Some(height) = saved.synced_height().checked_sub_count(BlockCount::ONE) else {
            return Self::default();
        };
        let frontier = ChainAnchor {
            height,
            hash: BlockHash::from_bytes(saved.cursor().frontier_hash()),
        };
        let coins = saved
            .funding_outputs()
            .iter()
            .map(|output| {
                (
                    output.gindex,
                    Coin {
                        slot: output.p_slot,
                        amount: output.amount,
                        own: output.lineage.is_personas_own(),
                        tx_hash: output.tx_hash,
                        height: output.height,
                        spendable_height: output.spendable_height,
                    },
                )
            })
            .collect();
        let confirmed = saved
            .bond_post_matches()
            .iter()
            .filter(|matched| shekyl_wire::transaction::is_join_market_post_kind(matched.post_kind))
            .map(|matched| matched.p_canonical_id)
            .collect();
        Self {
            frontier: Some(frontier),
            coins,
            confirmed,
            released: saved.pending_releases().keys().copied().collect(),
        }
    }

    /// The last block the scan has verified, inclusive; `None` without
    /// evidence.
    pub(crate) fn frontier(&self) -> Option<BlockHeight> {
        self.frontier.map(|frontier| frontier.height)
    }

    /// The last block the scan has verified, by height and hash; `None`
    /// without evidence.
    pub(crate) fn frontier_anchor(&self) -> Option<ChainAnchor> {
        self.frontier
    }

    /// Whether the scan has verified the block at `height`: an inclusive
    /// frontier against an inclusive height, such as an end date.
    pub(crate) fn covers(&self, height: BlockHeight) -> bool {
        self.frontier
            .is_some_and(|frontier| frontier.height >= height)
    }

    /// Whether there is evidence at all.
    pub(crate) fn has_evidence(&self) -> bool {
        self.frontier.is_some()
    }

    /// The unspent output at `gindex`, if the scan holds it.
    pub(crate) fn coin(&self, gindex: &GlobalOutputIndex) -> Option<Coin> {
        self.coins.get(gindex).copied()
    }

    /// The persona at `slot`'s own unspent outputs ([`Coin::own`]), in
    /// index order: never a coin anyone else sent to it.
    pub(crate) fn own_coins_of(&self, slot: PSlot) -> impl Iterator<Item = GlobalOutputIndex> + '_ {
        self.coins
            .iter()
            .filter(move |(_, coin)| coin.slot == slot && coin.own)
            .map(|(gindex, _)| *gindex)
    }

    /// Whether the bond of `persona` is live by the scan: it matched the
    /// persona's JoinMarket post and no `Release` of it since. The same
    /// rule over the saved state is `staking_read::live_bonded_personas`,
    /// which also leaves out the retired.
    pub(crate) fn bond_live(&self, persona: &PCanonicalId) -> bool {
        self.confirmed.contains(persona) && !self.released.contains(persona)
    }

    /// Personas whose `Release` the scan matched.
    pub(crate) fn released(&self) -> &BTreeSet<PCanonicalId> {
        &self.released
    }

    /// Every unspent output with the place a plan's due reads: its slot,
    /// paying transaction and heights.
    pub(crate) fn coins(&self) -> impl Iterator<Item = (GlobalOutputIndex, Coin)> + '_ {
        self.coins.iter().map(|(gindex, coin)| (*gindex, *coin))
    }
}

impl LiveFunding for StakeScan {
    fn contains_output(&self, gindex: &GlobalOutputIndex) -> bool {
        self.coins.contains_key(gindex)
    }
}

impl Judge for StakeScan {
    /// The one end-date judge.
    ///
    /// Without evidence a record is [`Verdict::Open`]. A stake whose post
    /// the scan matched, and a claim, drain, or exit whose every reserved
    /// input is spent, is [`Verdict::Landed`], whatever the end date. Once
    /// the scan covers the end date, a stake whose every input is spent
    /// with no match is [`Verdict::Held`], and any other record is
    /// [`Verdict::Ended`] with the outcome [`end_date_disposition`] names.
    /// Before it, the record is [`Verdict::Open`].
    fn judge(&self, record: Judged<'_>) -> Verdict {
        if !self.has_evidence() {
            return Verdict::Open;
        }
        if record.kind == RecordKind::Post && self.confirmed.contains(record.persona) {
            return Verdict::Landed;
        }
        let reached = self.covers(end_date(record.reference_height, REFERENCE_MAX_AGE));
        match end_date_disposition(record.kind, record.reserved, record.terminal, self) {
            Disposition::Settled => Verdict::Landed,
            Disposition::Hold if reached => Verdict::Held,
            Disposition::Release(outcome) if reached => Verdict::Ended(outcome),
            Disposition::Hold | Disposition::Release(_) => Verdict::Open,
        }
    }
}

/// What the end date does with a record, given the live funding set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    /// A stake whose every reserved input is gone, no match seen.
    Hold,
    /// A claim, drain, or exit whose every reserved input is gone: landed.
    Settled,
    /// The record did not land, with this outcome.
    Release(OutcomeKind),
}

/// Classify `reserved` against `live`.
///
/// Precedence: every reserved input gone is [`Disposition::Hold`] for a
/// post and [`Disposition::Settled`] for every other kind; some gone is
/// [`OutcomeKind::SpentElsewhere`]; an empty reservation on a post is
/// [`OutcomeKind::Expired`], or [`OutcomeKind::Rejected`] when a verdict
/// was recorded (a bond post spends its funding, so an empty one did not
/// land and holds nothing); an empty reservation on any other kind is
/// [`OutcomeKind::EndedUnconfirmed`] (the zero-fee claim, whose landing the
/// scan cannot see); a recorded verdict is [`OutcomeKind::Rejected`];
/// otherwise [`OutcomeKind::Expired`].
fn end_date_disposition(
    kind: RecordKind,
    reserved: &[GlobalOutputIndex],
    terminal: Option<TerminalCause>,
    live: &impl LiveFunding,
) -> Disposition {
    if every_reserved_spent(reserved, live) {
        return if kind == RecordKind::Post {
            Disposition::Hold
        } else {
            Disposition::Settled
        };
    }
    let some_spent = reserved.iter().any(|g| !live.contains_output(g));
    let outcome = if some_spent {
        OutcomeKind::SpentElsewhere
    } else if reserved.is_empty() && kind != RecordKind::Post {
        OutcomeKind::EndedUnconfirmed(terminal)
    } else if let Some(cause) = terminal {
        OutcomeKind::Rejected(cause)
    } else {
        OutcomeKind::Expired
    };
    Disposition::Release(outcome)
}

#[cfg(test)]
#[path = "end_date_tests.rs"]
mod judge_tests;

#[cfg(test)]
#[path = "end_date_test_scan.rs"]
pub(crate) mod test_scan;

#[cfg(test)]
mod tests {
    use super::*;

    /// WR-Q3's invariant, beside the compile-time sentinel on
    /// [`REFERENCE_MAX_AGE`]: a record's end date is computed with the limit
    /// read now, so a raised limit would release records that can still
    /// land. This fails if the limit moves without the end-date release being
    /// revisited, and pins that the release uses the consensus constant.
    #[test]
    fn the_end_date_release_assumes_the_consensus_age_limit() {
        assert_eq!(
            crate::consensus_constants::FCMP_REFERENCE_BLOCK_MAX_AGE,
            100
        );
        assert_eq!(REFERENCE_MAX_AGE.to_raw(), 100);
        assert_eq!(
            REFERENCE_MAX_AGE.to_raw(),
            shekyl_curve_tree::REF_ANCHOR_AGE.to_raw()
                + shekyl_curve_tree::PROOF_VALIDITY_HORIZON.to_raw(),
            "the wallet's proof horizon and the release's limit are one number"
        );
    }
}
