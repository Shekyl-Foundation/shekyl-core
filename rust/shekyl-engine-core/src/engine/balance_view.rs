// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one-glance balance every wallet surface renders (the contract's
//! `get_balance`; WI-RPC-5), computed once, here, from the two authoritative
//! reads it composes: the ledger's [`BalanceSummary`] and the sealed staking
//! view's [`StakedBalance`].
//!
//! The ledger's half is [`BalanceSummary`] whole: balance = spendable +
//! syncing + incoming, with outgoing and unspendable beside it
//! (A17; the legs are defined in `shekyl-scanner`'s `balance` module).
//! Syncing is read against the curve tree's spend-ready set as the last
//! refresh left it (`CA-7`).
//!
//! Before this module the projection — how the two bonded legs sum, what an unreadable staking seal does to the staking
//! fields — lived in `shekyl-wallet-rpc` alone, and every other consumer of
//! the engine (the desktop wallet embeds it directly) either restated it or
//! shipped a different balance under the same name. A projection restated
//! is a projection that drifts; this is its single home, for the RPC to
//! serialize and for the GUI to consume.
//!
//! # Two arms, never a fabricated zero
//!
//! - **Degrade.** The sealed `.wallet.pscan` / `.wallet.pending` files could
//!   not be *read* ([`StakingReadError::File`] / [`StakingReadError::Codec`]):
//!   the ledger's legs stay authoritative and [`BalanceView::staking`] is
//!   `None`. Absence is structurally distinct from `0` — a staker must never
//!   be shown "nothing staked" over a bad seal.
//! - **Loud.** A seal that *loaded* but whose money totals overflow the
//!   money type is corrupt state and answers a [`BalanceViewError`]:
//!   [`BalanceViewError::SealedTotals`] when the staking read's own sums
//!   overflow, [`BalanceViewError::BondedLegs`] when those two legs each fit
//!   and their sum does not. Checked, not saturating — a clamped `u64::MAX`
//!   would render as a plausible (absurd) balance — and an error, not a
//!   panic, because hosts build with `panic = "abort"`. The two arms keep
//!   the client messages that predate this module.
//!
//! # One question to the ledger
//!
//! The balance, the staking facts and the wallet's heights come from one
//! question to the ledger owner ([`LedgerHandle::balance_read`]), so they
//! agree with each other; the seals are read after it. This module only
//! classifies that result and projects it, so the session-adoption flag has
//! one definition.

use shekyl_scanner::BalanceSummary;
use shekyl_types::{BlockHeight, ChainCount};
use shekyl_units::AtomicUnits;

use super::ledger_owner::{LedgerHandle, LedgerStopped};
use super::scan_floor::ScanStartFloorProvider;
use super::signer::EngineSignerKind;
use super::staking_read::{StakedBalance, StakingReadError, StakingReadView};
use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::Engine;

/// The staking half of the one-glance balance, projected from the sealed
/// staking view. Present only when that view could be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakedTotals {
    /// Bond principal under confirmed live bonds PLUS principal committed by
    /// in-flight sealed posts — the sum of the two bonded legs that
    /// [`StakedBalance`] keeps separate. This scalar exists for the
    /// one-glance surface; the legs stay distinct on the staking read.
    pub staked: AtomicUnits,
    /// Emission-reward money received and still unspent in staking-side
    /// outputs ([`StakedBalance::rewards_received_unspent`] verbatim). NOT a
    /// claim-era "accrued but unclaimed" entitlement — no such user-visible
    /// quantity exists in the archival design.
    pub claimable_rewards: AtomicUnits,
}

/// The contract's `get_balance`, as engine facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceView {
    /// The ledger's legs at the synced tip: the balance and each leg once.
    pub legs: BalanceSummary,
    /// The staking totals, or `None` when the sealed staking state could
    /// not be read (the degrade arm). A non-staker's totals are present and
    /// genuinely zero.
    pub staking: Option<StakedTotals>,
}

/// A balance snapshot with the wallet's heights, read in the same question
/// to the ledger, so composite reads (the RPC's `get_wallet_info`) agree
/// with the balance.
#[derive(Debug)]
pub struct BalanceSnapshot {
    pub view: BalanceView,
    /// The wallet's place on the chain as the gate counts it
    /// ([`Engine::wallet_position`]), at the ledger the balance was read
    /// from.
    pub position: ChainCount,
    /// The wallet's birthday: the height its restore started from.
    pub restore_from_height: BlockHeight,
    /// The full staking view the balance was projected from, when readable.
    pub staking: Option<StakingReadView>,
}

/// The loud arm: corrupt money totals. Every unreadable-seal case degrades
/// instead (see the module docs).
///
/// The two variants are the two client messages wallet RPC already served.
/// [`Self::BondedLegs`] is the glance sum; [`Self::SealedTotals`] is the
/// staking read's own aggregation. The [`Display`] text is that client
/// message, so the RPC mapping does not rephrase it.
///
/// [`Display`]: std::fmt::Display
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum BalanceViewError {
    /// The two bonded legs each fit in the money type and their sum does not.
    /// The supply cap keeps any legitimate sum far below `u64::MAX`, so this
    /// is corrupt state, not a large wallet.
    #[error("bonded principal legs exceed the money type (corrupt staking view)")]
    BondedLegs,
    /// [`StakingReadError::Overflow`]: the sealed totals overflowed while the
    /// staking read aggregated them.
    #[error("staking totals overflowed the money type (corrupt staking state)")]
    SealedTotals,
    /// The wallet is closing: its ledger answers no more questions.
    #[error(transparent)]
    LedgerStopped(#[from] LedgerStopped),
}

/// Project the one-glance balance from its two inputs. Pure; the
/// arithmetic lives here so it is tested once and consumed everywhere.
///
/// `staking: None` is the degrade arm and projects [`BalanceView::staking`]
/// absent. A non-staker passes `Some(&StakedBalance::ZERO)` — a true zero.
///
/// # Errors
///
/// [`BalanceViewError::BondedLegs`] when the two bonded legs sum past `u64`.
pub(crate) fn project_balance(
    summary: &BalanceSummary,
    staking: Option<&StakedBalance>,
) -> Result<BalanceView, BalanceViewError> {
    let staking = staking
        .map(|s| {
            s.bonded_principal_confirmed
                .checked_add(s.bonded_principal_pending)
                .map(|staked| StakedTotals {
                    staked,
                    claimable_rewards: s.rewards_received_unspent,
                })
                .ok_or(BalanceViewError::BondedLegs)
        })
        .transpose()?;
    Ok(BalanceView {
        legs: *summary,
        staking,
    })
}

/// Classify a staking read for the balance surface: unreadable degrades to
/// absence, corrupt totals are loud.
fn degrade_or_loud(
    result: Result<StakingReadView, StakingReadError>,
) -> Result<Option<StakingReadView>, BalanceViewError> {
    match result {
        Ok(view) => Ok(Some(view)),
        Err(
            e @ (StakingReadError::File(_)
            | StakingReadError::Codec(_)
            | StakingReadError::RecordsNotLoaded(_)),
        ) => {
            tracing::warn!(error = %e, "staking read failed; balance degrades its staking fields");
            Ok(None)
        }
        Err(e @ (StakingReadError::Overflow | StakingReadError::InvalidHoldings)) => {
            tracing::warn!(error = %e, "staking read corrupt; balance fails loud");
            Err(BalanceViewError::SealedTotals)
        }
        Err(StakingReadError::LedgerStopped(stopped)) => Err(stopped.into()),
    }
}

// `F = WalletFile` / `L = LedgerHandle`: the same specialization as the staking
// read this composes. Free function, not an inherent `Engine::` method: the
// product door is `StakeFacade::balance_view` / `balance_snapshot`
// (`ENGINE_COMPOSITION_DECOMPOSITION.md`, the 2026-09-02 inherent-API freeze).
#[allow(private_bounds)]
pub(super) async fn balance_snapshot<S, D, E, R, P>(
    engine: &Engine<S, D, LedgerHandle, E, R, P, shekyl_engine_file::WalletFile>,
) -> Result<BalanceSnapshot, BalanceViewError>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine,
{
    // A spendable output the curve tree cannot serve yet is not spendable
    // yet, still syncing (`CA-7`), by the predicate the send's selection
    // applies. The readiness is the one last published; before the first,
    // nothing is registered, so nothing is served. It is read before the
    // question: the refresh ingests a block into the tree, which publishes,
    // before it merges the block into the ledger, so the ledger the owner
    // answers from is never older than the readiness. A block merged in
    // between reads as still syncing, never as spendable early.
    let readiness = engine.curve_tree.published_readiness();
    let read = engine.ledger.balance_read(readiness).await?;
    // The same claimed tip `staking_info` judges a due stake by. A node
    // that has not claimed one leaves the serve sentence unsaid; it does
    // not fail the balance.
    let chain_tip = crate::engine::pscan::block_source::daemon_claimed_tip(&engine.daemon)
        .await
        .ok();
    let staking = degrade_or_loud(engine.staking_read_view_with_facts(&read.staking, chain_tip))?;
    let view = project_balance(&read.summary, staking.as_ref().map(|v| &v.balance)).inspect_err(
        |e| tracing::warn!(error = %e, "balance projection refused a corrupt staking total"),
    )?;
    Ok(BalanceSnapshot {
        view,
        position: engine.wallet_position_at(read.staking.ledger_tip),
        restore_from_height: read.restore_from_height,
        staking,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(spendable: u64, outgoing: u64, unspendable: u64) -> BalanceSummary {
        BalanceSummary {
            spendable: AtomicUnits::from_raw(spendable),
            outgoing: AtomicUnits::from_raw(outgoing),
            unspendable: AtomicUnits::from_raw(unspendable),
            ..BalanceSummary::default()
        }
    }

    #[test]
    fn the_ledger_legs_pass_through_whole() {
        let legs = summary(40, 5, 7);
        let v = project_balance(&legs, Some(&StakedBalance::ZERO)).unwrap();
        assert_eq!(v.legs, legs);
        // A non-staker's zeros are true zeros, present, not the degrade arm.
        assert_eq!(
            v.staking,
            Some(StakedTotals {
                staked: AtomicUnits::ZERO,
                claimable_rewards: AtomicUnits::ZERO
            })
        );
    }

    #[test]
    fn staked_sums_the_two_bonded_legs_and_rewards_pass_through() {
        let staking = StakedBalance {
            bonded_principal_confirmed: AtomicUnits::from_raw(70_000),
            bonded_principal_pending: AtomicUnits::from_raw(30_000),
            rewards_received_unspent: AtomicUnits::from_raw(1_234),
        };
        let v = project_balance(&summary(40, 0, 0), Some(&staking)).unwrap();
        let totals = v.staking.unwrap();
        assert_eq!(totals.staked, AtomicUnits::from_raw(100_000));
        assert_eq!(totals.claimable_rewards, AtomicUnits::from_raw(1_234));
        assert_eq!(
            v.legs.spendable,
            AtomicUnits::from_raw(40),
            "the ledger legs untouched"
        );
    }

    #[test]
    fn an_unreadable_staking_seal_is_absence_not_zero() {
        let v = project_balance(&summary(40, 0, 0), None).unwrap();
        assert_eq!(v.staking, None);
        assert_eq!(
            v.legs.spendable,
            AtomicUnits::from_raw(40),
            "the ledger legs stay authoritative"
        );
    }

    #[test]
    fn bonded_legs_past_the_money_type_are_loud_not_saturated() {
        let staking = StakedBalance {
            bonded_principal_confirmed: AtomicUnits::from_raw(u64::MAX),
            bonded_principal_pending: AtomicUnits::from_raw(1),
            rewards_received_unspent: AtomicUnits::ZERO,
        };
        assert_eq!(
            project_balance(&summary(0, 0, 0), Some(&staking)).unwrap_err(),
            BalanceViewError::BondedLegs
        );
    }

    #[test]
    fn unreadable_seal_degrades_and_overflow_is_loud() {
        let view = StakingReadView {
            staking_enabled: false,
            balance: StakedBalance::ZERO,
            outputs: vec![],
            pscan_synced_height: None,
            recovery_pending_reopen: false,
            in_flight: vec![],
            outcomes: vec![],
        };
        assert!(degrade_or_loud(Ok(view)).unwrap().is_some());
        let unreadable = StakingReadError::File(shekyl_engine_file::WalletFileError::Io(
            std::io::Error::other("disk gone"),
        ));
        assert!(degrade_or_loud(Err(unreadable)).unwrap().is_none());
        let undecodable = StakingReadError::Codec(
            shekyl_engine_state::WalletLedgerError::UnsupportedFormatVersion { file: 1, binary: 2 },
        );
        assert!(degrade_or_loud(Err(undecodable)).unwrap().is_none());
        let sealed = degrade_or_loud(Err(StakingReadError::Overflow)).unwrap_err();
        assert_eq!(sealed, BalanceViewError::SealedTotals);
        assert_eq!(
            sealed.to_string(),
            "staking totals overflowed the money type (corrupt staking state)"
        );
        assert_eq!(
            BalanceViewError::BondedLegs.to_string(),
            "bonded principal legs exceed the money type (corrupt staking view)"
        );
    }
}
