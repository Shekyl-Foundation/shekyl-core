// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The staking records' wire keywords, and the one map from the engine's
//! records onto them.
//!
//! `staking_info` names each outstanding record's kind and state and each
//! ending's outcome and whether it returned funds; `stake` names the state of the stake it planned. The
//! wallet RPC and the GUI wallet both show these words, so they are spelled
//! here once: a second copy drifted before, when `stake` said
//! `pending_dispatch` for the record `staking_info` calls `pending`
//! (`INPUT_GRAMMAR.md` §16.5).

use shekyl_engine_core::{InFlightState, ReportedOutcome, StageNow, StageVerb};
use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind};

crate::keyword_set! {
    /// What a staking record does (`staking_info`'s `kind`).
    pub enum StakingRecordKind {
        /// A bond post.
        Stake = "stake",
        /// An emission-reward claim the wallet makes on its own.
        Claim = "claim",
        /// A return of staking funds to the principal balance.
        Drain = "drain",
        /// The release of a stake. The user's word, not the `Release` the
        /// engine's record is named for.
        Exit = "exit",
    }
}

impl From<RecordKind> for StakingRecordKind {
    fn from(kind: RecordKind) -> Self {
        match kind {
            RecordKind::Post => Self::Stake,
            RecordKind::Claim => Self::Claim,
            RecordKind::Drain => Self::Drain,
            RecordKind::Release => Self::Exit,
        }
    }
}

crate::keyword_set! {
    /// Where an outstanding staking record stands (`staking_info`'s `state`,
    /// and `stake`'s).
    pub enum StakingRecordState {
        /// A stake whose shards are being fetched. Nothing has been sent.
        Gathering = "gathering",
        /// A stake whose shards are all held, waiting for its owner's agreement.
        Ready = "ready",
        /// Saved, not yet sent: a planned stake, or a sealed post. While it is
        /// due and cannot be sent, the record's reason says why.
        Pending = "pending",
        /// Offered to the node and still able to land.
        Dispatched = "dispatched",
        /// A node refused it and its end date has not passed.
        Refused = "refused",
        /// The wallet has passed its end date and the staking scan has not:
        /// it can no longer be mined, and may already have been.
        Confirming = "confirming",
        /// The staking scan passed its end date and it did not land.
        Expired = "expired",
        /// Past its end date with every reserved input spent and no
        /// confirmation seen.
        Held = "held",
    }
}

impl From<InFlightState> for StakingRecordState {
    fn from(state: InFlightState) -> Self {
        match state {
            InFlightState::Gathering { .. } => Self::Gathering,
            InFlightState::Ready { .. } => Self::Ready,
            // A plan not yet signed is `pending` (WR-Q1), as a sealed post is.
            InFlightState::Planned { .. }
            | InFlightState::Pending
            | InFlightState::AwaitingServe => Self::Pending,
            InFlightState::Dispatched => Self::Dispatched,
            InFlightState::Refused { .. } => Self::Refused,
            InFlightState::Confirming { .. } => Self::Confirming,
            InFlightState::Expired { .. } => Self::Expired,
            InFlightState::Held => Self::Held,
        }
    }
}

/// Where the stake stands when a verb refuses outside its stage (`-29555`'s
/// `stage`): `idle`, or the state [`StakingRecordState`] gives the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakeStageWord {
    /// No stake is on its way.
    Idle,
    /// A stake on its way, in this state.
    InFlight(StakingRecordState),
}

impl StakeStageWord {
    /// The wire keyword.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::InFlight(state) => state.as_str(),
        }
    }
}

impl serde::Serialize for StakeStageWord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl crate::names::WireNames for StakeStageWord {
    /// `idle`, and every word of [`StakingRecordState`].
    fn collect(names: &mut crate::names::Names) {
        names.keyword(Self::Idle.as_str());
        StakingRecordState::collect(names);
    }
}

impl From<StageNow> for StakeStageWord {
    fn from(stage: StageNow) -> Self {
        Self::InFlight(match stage {
            StageNow::Idle => return Self::Idle,
            StageNow::Gathering => StakingRecordState::Gathering,
            StageNow::Ready => StakingRecordState::Ready,
            StageNow::Pending => StakingRecordState::Pending,
            StageNow::Dispatched => StakingRecordState::Dispatched,
            StageNow::Refused => StakingRecordState::Refused,
        })
    }
}

/// The method that applies to the stake instead (`-29555`'s `verb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakeVerbWord {
    /// Make a stake.
    Stake,
    /// End one that is not funded.
    StakeCancel,
    /// Withdraw one that is funded.
    Unstake,
}

impl StakeVerbWord {
    /// The method's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stake => "stake",
            Self::StakeCancel => "stake_cancel",
            Self::Unstake => "unstake",
        }
    }
}

impl From<StageVerb> for StakeVerbWord {
    fn from(verb: StageVerb) -> Self {
        match verb {
            StageVerb::Stake => Self::Stake,
            StageVerb::Cancel => Self::StakeCancel,
            StageVerb::Unstake => Self::Unstake,
        }
    }
}

crate::keyword_set! {
    /// How a staking record ended without landing (`staking_info`'s
    /// `outcome`).
    pub enum StakingOutcome {
        /// A node refused it and its end date passed.
        Rejected = "rejected",
        /// Its end date passed with every reserved input still live.
        Expired = "expired",
        /// A record that reserves nothing reached its end date unseen.
        EndedUnconfirmed = "ended-unconfirmed",
        /// Its reserved inputs were partly spent by another transaction.
        SpentElsewhere = "spent-elsewhere",
        /// The owner withdrew a planned stake before it was signed.
        Withdrawn = "withdrawn",
        /// A planned stake's shards could no longer be bonded.
        Unbondable = "unbondable",
        /// A planned stake could not be signed within its maximum wait.
        WaitedOut = "waited-out",
        /// The send that funds a planned stake could no longer land.
        Unfunded = "unfunded",
        /// The owner cancelled a stake before it was funded.
        Cancelled = "cancelled",
        /// No one holds a shard the stake names, so it was never funded.
        Unheld = "unheld",
        /// The balance no longer covered the stake when its shards were held.
        BalanceShort = "balance-short",
    }
}

impl From<OutcomeKind> for StakingOutcome {
    fn from(outcome: OutcomeKind) -> Self {
        match outcome {
            OutcomeKind::Rejected(_) => Self::Rejected,
            OutcomeKind::Expired => Self::Expired,
            OutcomeKind::EndedUnconfirmed(_) => Self::EndedUnconfirmed,
            OutcomeKind::SpentElsewhere => Self::SpentElsewhere,
            OutcomeKind::Withdrawn => Self::Withdrawn,
            OutcomeKind::Unbondable => Self::Unbondable,
            OutcomeKind::WaitedOut => Self::WaitedOut,
            OutcomeKind::Unfunded => Self::Unfunded,
            OutcomeKind::Cancelled => Self::Cancelled,
            OutcomeKind::Unheld => Self::Unheld,
            OutcomeKind::BalanceShort => Self::BalanceShort,
        }
    }
}

crate::keyword_set! {
    /// Whether an ending returned funds (`staking_info`'s outcome `funds`).
    pub enum StakingOutcomeFunds {
        /// The record held funds, and they came back.
        Returned = "returned",
        /// The record held no funds, so nothing came back.
        NoneHeld = "none-held",
    }
}

impl From<&ReportedOutcome> for StakingOutcomeFunds {
    fn from(outcome: &ReportedOutcome) -> Self {
        if outcome.returned_funds() {
            Self::Returned
        } else {
            Self::NoneHeld
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text of one schema in the published contract: from its name to
    /// the next schema at the same indent.
    fn schema(name: &str) -> &'static str {
        let contract = include_str!("../../../docs/api/wallet_rpc.yaml");
        let head = format!("\n    {name}:\n");
        let start = contract
            .find(&head)
            .unwrap_or_else(|| panic!("no schema {name}"));
        let body = &contract[start + head.len()..];
        let end = body
            .match_indices("\n    ")
            .find(|(i, _)| !body[i + 5..].starts_with(' '))
            .map_or(body.len(), |(i, _)| i);
        &body[..end]
    }

    /// Every keyword is one its schema in the published contract names, so
    /// the wire and the spec move together: kinds and states in
    /// `StakingInFlightEntry`, outcomes in `StakingOutcomeEntry`.
    #[test]
    fn every_keyword_is_named_by_its_schema() {
        let in_flight = schema("StakingInFlightEntry");
        let outcomes = schema("StakingOutcomeEntry");
        // Every member, from the set's own list: a new word cannot be left
        // out of the check.
        let kinds = StakingRecordKind::WORDS;
        let states = StakingRecordState::WORDS;
        let endings = StakingOutcome::WORDS;
        for word in kinds.iter().chain(states) {
            assert!(
                in_flight.contains(&format!("`{word}`")),
                "`{word}` is not named by StakingInFlightEntry"
            );
        }
        let funds = StakingOutcomeFunds::WORDS;
        for word in endings.iter().chain(funds) {
            assert!(
                outcomes.contains(&format!("`{word}`")),
                "`{word}` is not named by StakingOutcomeEntry"
            );
        }
        // A negative control: the slice is one schema, so a word only
        // another schema names is not found in it.
        assert!(!outcomes.contains("`dispatched`"));
    }

    /// `stake`'s reply names the state `staking_info` reads for the record
    /// it saved: the contract's one enum value for it is this keyword.
    #[test]
    fn the_stake_reply_state_is_the_saved_stakes_state() {
        let saved = StakingRecordState::from(InFlightState::Gathering {
            shards: None,
            wait: None,
        });
        assert_eq!(saved, StakingRecordState::Gathering);
        assert!(
            schema("StakeResult").contains(&format!("enum: [{}]", saved.as_str())),
            "StakeResult.state's enum is not the saved stake's keyword"
        );
    }
}
