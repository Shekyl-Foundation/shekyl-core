// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What `staking_info` reports about staking work in flight and how it
//! ended (`WALLET_RPC_STAKING_OUTCOMES.md` WR-Q1, WR-Q2, WR-Q5, WR-Q6).
//!
//! `refused`, `expired`, `confirming`, `dispatched` and a plain `pending`
//! are a projection of the sealed [`PendingPostBlock`] and the wallet
//! ledger's synced tip. None of them is read from the dispatcher's
//! in-memory sets, so a restart reads those the same way.
//!
//! [`InFlightState::AwaitingServe`] is not sealed. A post the send would
//! offer ([`first_send_ready`] on the daemon-claimed tip) whose persona's
//! onion is not confirmed reads that state, and the sealed record under it
//! stays `pending`. Each read asks the lane and the tip again, so a restart
//! reads it from a lane that is down until the host confirms.
//!
//! The other live input is how far an unfunded stake's gather is, which the
//! stake engine publishes ([`StakeProgress`]) and a restart starts over.
//!
//! Nothing here names a persona, a slot, a funding output or the bond-post
//! delay (WR-Q5): the report says what kind of work it was and where it
//! stands, and a wallet acts on the active persona.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pending_post_block::{
    end_date, end_date_disposition, record_was_sent, EndDateDisposition, OutcomeKind, RecordKind,
    SealedRecord, StakingOutcome, TerminalCause,
};
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::{PendingPostBlock, PendingPostState, PlanWait};
use shekyl_types::{BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};
use shekyl_units::AtomicUnits;
use tokio::sync::RwLock;

use super::ledger_owner::LedgerHandle;
use super::pscan::dispatch_select::first_send_ready;
use super::pscan::end_date::REFERENCE_MAX_AGE;
use super::signer::EngineSignerKind;
use super::stake_engine::{GatherWait, OpenStakePhase, StakeProgress};
use super::stake_facade::StakeFacade;
use super::stake_services::ShardProgress;
use super::traits::{DaemonEngine, EconomicsEngine, PendingTxEngine, RefreshEngine};
use super::Engine;

/// One live pending record, as `staking_info`'s `in_flight` reports it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InFlightRecord {
    /// Which staking action the record carries.
    pub kind: RecordKind,
    /// Where it stands.
    pub state: InFlightState,
    /// Its sends so far; `None` when it was never handed to a daemon.
    pub sends: Option<Sends>,
    /// What the record still holds (WR-Q6): the amounts of its reserved
    /// inputs that are still unspent. Zero when nothing is held, as for a
    /// `Held` stake or an empty reservation. `None` when the staking scan
    /// has produced no evidence yet, so what is held cannot be read; zero
    /// would say nothing is held.
    pub reserved: Option<AtomicUnits>,
}

impl std::fmt::Debug for InFlightRecord {
    /// Redacts `reserved`: the amount ties a persona's funding to its
    /// staking work, the same class as the funding records it is summed
    /// from (`PFundingOutputRecord`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightRecord")
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("sends", &self.sends)
            .field("reserved", &"<redacted>")
            .finish()
    }
}

/// A record's sends: a fact independent of where it stands, so a rejected or
/// expired record still says when it first went out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sends {
    /// The tip height the first send was judged against.
    pub first_at_height: BlockHeight,
    /// Total sends, the first included.
    pub attempts: u32,
}

/// Where a live pending record stands (WR-Q1 as amended 2026-10-16, with
/// the `held` stake of 2026-10-17).
///
/// Precedence follows whether the transaction can still land: a record that
/// saw a terminal verdict is `Refused` until its end date and `Expired`
/// after it, still carrying the cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InFlightState {
    /// A stake whose shards are being gathered (`MARKET_STAKE_ENTRY.md`
    /// SL-D11). Nothing is funded.
    Gathering {
        /// How many of its shards are held; `None` until the gather has read
        /// which are owed.
        shards: Option<ShardProgress>,
        /// Why the last pass did not finish, if it did not.
        wait: Option<GatherWait>,
    },
    /// A stake whose shards are all held, waiting for its owner to agree to
    /// fund it (SL-D19). Nothing is funded.
    Ready {
        /// What it would be funded with, before the privacy padding.
        amount: AtomicUnits,
    },
    /// A stake that has not been sent (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3):
    /// a plan, or a post never sent whose re-sign is blocked. `wait` is why
    /// its last attempt at or past due was not signed, if one was blocked
    /// (ruled 2026-11-26: "`in_flight` shows the reason"). The wire calls it
    /// `pending`, the state WR-Q1 ruled a planned stake fits.
    Planned {
        /// Why the last attempt was blocked, if it was.
        wait: Option<PlanWait>,
    },
    /// Sealed, not yet sent.
    Pending,
    /// A stake the send would offer this moment, held because this wallet
    /// does not yet serve its persona over Tor. The post names the persona
    /// to the market, so it leaves only once the persona can be reached
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q4). "This moment" is
    /// [`first_send_ready`] on the daemon-claimed tip: due, at the canonical
    /// reference, and still able to land. The wire calls it `pending`; why
    /// the wallet cannot serve is the serving alarm's to say.
    AwaitingServe,
    /// Offered to the node at least once and still able to land.
    Dispatched,
    /// A daemon refused it outright and its end date has not passed. Not
    /// final: nothing more is sent, and the record stays until the end
    /// date, because only the chain can say whether the bytes land
    /// (BD-Q3 Rule 2). What it still holds is [`InFlightRecord::reserved`],
    /// which is zero when the record reserved nothing.
    Refused {
        /// What the daemon said.
        cause: TerminalCause,
        /// The end date; what the record holds returns once the staking scan
        /// is past it.
        funds_return_at: BlockHeight,
    },
    /// The end date has passed, so the transaction can never be mined. What
    /// the record holds returns once the staking scan is past
    /// `funds_return_at`.
    Expired {
        /// The end date.
        funds_return_at: BlockHeight,
        /// What a daemon said, if it refused the record before the end date.
        cause: Option<TerminalCause>,
    },
    /// A stake past its end date whose every reserved input is spent, with
    /// no confirmation seen. It is either the stake itself, landed and not
    /// matched, or a spend elsewhere; the record is held so a stake that did
    /// land keeps its slot, and the integrity alarm is raised. Nothing is
    /// returned, because nothing reserved is left.
    Held,
}

impl InFlightState {
    /// The block after which a refused or expired record can no longer be
    /// mined, and what it holds returns; `None` in every other state, which
    /// has no end date to show.
    #[must_use]
    pub const fn funds_return_at(&self) -> Option<BlockHeight> {
        match self {
            Self::Refused {
                funds_return_at, ..
            }
            | Self::Expired {
                funds_return_at, ..
            } => Some(*funds_return_at),
            Self::Gathering { .. }
            | Self::Ready { .. }
            | Self::Planned { .. }
            | Self::Pending
            | Self::AwaitingServe
            | Self::Dispatched
            | Self::Held => None,
        }
    }

    /// The user sentence for a refused or held record, and for an expired
    /// one a daemon refused (rule 81); `None` for every other state, which
    /// needs none. It never says the record holds funds: a zero-fee claim
    /// reserves none, and only [`InFlightRecord::reserved`] knows (WR-Q6).
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Refused { cause, .. } => {
                Some(format!("{} Nothing more will be sent.", refusal(cause)))
            }
            Self::Expired {
                cause: Some(cause), ..
            } => Some(refusal(cause).into_owned()),
            Self::Held => Some(
                "Every input this stake set aside has been spent, but the wallet has not \
                 seen the stake confirm. It is kept rather than withdrawn, so a stake that \
                 did land is not lost. This should not happen; check the wallet's logs."
                    .to_owned(),
            ),
            // How many pieces are held says whether the stake moves; once
            // all are, only the wait is news.
            Self::Gathering { shards, wait } => {
                let held = shards
                    .filter(|shards| shards.held < shards.owed)
                    .map(|shards| {
                        format!(
                            "{} of {} shards are on this computer.",
                            shards.held, shards.owed
                        )
                    });
                let wait = wait.map(|wait| gather_wait(wait).to_owned());
                match (held, wait) {
                    (Some(held), Some(wait)) => Some(format!("{held} {wait}")),
                    (held, wait) => held.or(wait),
                }
            }
            Self::Ready { .. } => Some(
                "Everything this stake must keep is on this computer. Confirm it to \
                 fund it, or cancel it."
                    .to_owned(),
            ),
            Self::Planned { wait: Some(wait) } => Some(plan_wait(*wait).to_owned()),
            Self::AwaitingServe => Some(
                "Your stake is due and signed. It is sent once this wallet can serve it over \
                 Tor, which takes a few minutes after it starts; if it takes longer, the \
                 wallet's alarms say why."
                    .to_owned(),
            ),
            Self::Planned { wait: None }
            | Self::Pending
            | Self::Dispatched
            | Self::Expired { cause: None, .. } => None,
        }
    }
}

/// The two sentences for one [`PlanWait`] (rule 81).
///
/// `gathering` is a stake that has not been funded: nothing has left the
/// balance, so that sentence never says funds come back. `due` is a stake
/// that is due, whose funds can still return. A new wait reason supplies
/// both, in this one match.
struct WaitSentences {
    gathering: &'static str,
    due: &'static str,
}

/// Both sentences for `wait`. Exhaustive: a new [`PlanWait`] does not
/// compile until each sentence is written.
fn wait_sentences(wait: PlanWait) -> WaitSentences {
    match wait {
        PlanWait::NodeUnreachable => WaitSentences {
            gathering: "Your node cannot be reached. The stake goes on once it can be.",
            due: "Your stake is due, but your node cannot be reached. It is sent once it can be.",
        },
        PlanWait::NodeSyncing => WaitSentences {
            gathering:
                "Your node is still catching up with the chain. The stake goes on once it has.",
            due: "Your stake is due, but your node is still catching up. It is sent once it has.",
        },
        PlanWait::WalletBehind => WaitSentences {
            gathering:
                "This wallet is still reading the chain for your stake. The stake goes on once \
                 it has.",
            due: "Your stake is due, but this wallet is still catching up with the chain. It is \
                 sent once it has.",
        },
        PlanWait::FeeAboveFunding => WaitSentences {
            gathering: "Network fees are above what this stake can pay. It goes on when fees fall.",
            due: "Your stake is due, but network fees are above what its funds can pay. It is \
                 sent when fees fall; if they stay high too long, it stops and its funds come \
                 back to this wallet.",
        },
        PlanWait::NodeMismatch => WaitSentences {
            gathering: "Your node's answers do not match the chain this wallet checked. They are \
                 asked for again.",
            due: "Your stake is due, but your node's answers do not match the chain this wallet \
                 checked. It is retried; if this lasts too long, the stake stops and its funds \
                 come back to this wallet.",
        },
        PlanWait::StoreFailed => WaitSentences {
            gathering: "The data this stake must keep could not be written to disk. Check free \
                 space; it is tried again.",
            due: "Your stake is due, but a shard it must keep could not be written to disk. \
                 Check free space; if this lasts too long, the stake stops and its funds \
                 come back to this wallet.",
        },
        PlanWait::AssemblyFailed => WaitSentences {
            gathering:
                "The stake's funding could not be put together (the wallet's log says why). \
                 It is tried again.",
            due: "Your stake is due, but it could not be put together (the wallet's log says \
                 why). It is retried; if this lasts too long, the stake stops and its funds \
                 come back to this wallet.",
        },
        PlanWait::PredecessorServing => WaitSentences {
            gathering:
                "Another of your stakes is still being served from this wallet. This one goes \
                 on when that one stops.",
            due: "Your stake is due, but another of your stakes is still being served from this \
                 wallet. Only one is served at a time, so this one starts when that one stops.",
        },
        PlanWait::ShardUnavailable => WaitSentences {
            gathering: "Your node could not get a shard this stake must keep: none of the \
                 stakers who hold it answered. It is asked for again.",
            due: "Your stake is due, but your node could not get a shard it must keep: \
                 none of the stakers who hold it answered. It is retried; if this lasts too \
                 long, the stake stops and its funds come back to this wallet.",
        },
        PlanWait::ShardFetchBusy => WaitSentences {
            gathering:
                "Your node is busy fetching another shard. The stake goes on once that fetch \
                 is done.",
            due: "Your stake is due, and your node is busy fetching another shard. It \
                 is sent once that fetch is done.",
        },
        PlanWait::NodeTorOff => WaitSentences {
            gathering: "Your node runs without Tor, so it cannot get the shards it no longer \
                 keeps. Turn Tor on for your node.",
            due: "Your stake is due, but your node runs without Tor, so it cannot get the \
                 shards it no longer keeps. Turn Tor on for your node; if this lasts too \
                 long, the stake stops and its funds come back to this wallet.",
        },
        PlanWait::NodeTorDown => WaitSentences {
            gathering:
                "Your node's Tor is not running right now, so it cannot get the shards it no \
                 longer keeps. They are asked for again.",
            due:
                "Your stake is due, but your node's Tor is not running right now, so it cannot get \
                 the pieces of the archive it no longer keeps. It is retried; if this lasts too \
                 long, the stake stops and its funds come back to this wallet.",
        },
    }
}

/// What an unfunded stake waits for, in the user's words (rule 81). Nothing
/// has left the wallet's balance and no wait has a limit, so no sentence
/// speaks of funds coming back.
fn gather_wait(wait: GatherWait) -> &'static str {
    match wait {
        GatherWait::BalanceNotReady => {
            "Everything this stake must keep is on this computer. Part of your balance \
             cannot be spent yet, so the stake is funded once it can be."
        }
        GatherWait::FundsReturning => {
            "Everything this stake must keep is on this computer. An earlier stake's funds \
             are still returning to your balance, so this one is funded after that."
        }
        GatherWait::Blocked(wait) => wait_sentences(wait).gathering,
    }
}

/// Why a due stake was not signed, in the user's words (rule 81).
fn plan_wait(wait: PlanWait) -> &'static str {
    wait_sentences(wait).due
}

/// A durable outcome as reported: the sealed [`StakingOutcome`] without its
/// persona.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportedOutcome {
    /// Which staking action ended.
    pub kind: RecordKind,
    /// How it ended.
    pub outcome: OutcomeKind,
    /// The tip height when the ending was written.
    pub at_height: BlockHeight,
    /// Whether the record was ever sent, so anyone who saw it can link a
    /// later spend of its funds to it.
    pub sent: bool,
}

impl From<&StakingOutcome> for ReportedOutcome {
    fn from(o: &StakingOutcome) -> Self {
        Self {
            kind: o.kind,
            outcome: o.outcome,
            at_height: o.at_height,
            sent: o.sent,
        }
    }
}

/// The sentence a sent record's ending carries, because its inputs' key
/// images were published to every node that saw it (WR-Q5).
pub const LINKAGE_SENTENCE: &str =
    "Anyone who saw this attempt can link a later spend of these funds to it.";

impl ReportedOutcome {
    /// The user sentence for this ending (WR-Q2, rule 81), with the linkage
    /// sentence when the record was sent and its funds came back.
    #[must_use]
    pub fn reason(&self) -> String {
        let (sentence, linkable) = match self.outcome {
            OutcomeKind::Rejected(cause) => (
                format!("{} {}", refusal(&cause), funds_back(self.kind)),
                true,
            ),
            OutcomeKind::Expired => (
                format!(
                    "The {} was not accepted in time and has been withdrawn. {}",
                    noun(self.kind),
                    funds_back(self.kind)
                ),
                true,
            ),
            OutcomeKind::EndedUnconfirmed(cause) => {
                let unconfirmed = "This reward claim could not be confirmed. If it was \
                                   accepted, the reward it earned will appear in your balance.";
                (
                    match cause {
                        Some(cause) => format!("{} {unconfirmed}", refusal(&cause)),
                        None => unconfirmed.to_owned(),
                    },
                    false,
                )
            }
            // A stake that never left this wallet (a plan, BD-Q3) ends with
            // its persona: what is left returns to the wallet's own balance.
            OutcomeKind::SpentElsewhere if !self.sent => (
                format!(
                    "Some of the funds set aside for this {} were spent by another \
                     transaction, so it was stopped before anything was sent. The \
                     rest are being returned to this wallet. This should not happen; \
                     check the wallet's logs and your keys.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::SpentElsewhere if self.kind == RecordKind::Post => (
                "Some of the funds set aside for this stake were spent by another \
                 transaction. The rest are being returned to this wallet. This \
                 should not happen; check the wallet's logs and your keys."
                    .to_owned(),
                true,
            ),
            OutcomeKind::SpentElsewhere => (
                "Some of the funds set aside for this were spent by another \
                 transaction. The rest are spendable again. This should not \
                 happen; check the wallet's logs and your keys."
                    .to_owned(),
                true,
            ),
            OutcomeKind::Withdrawn => (
                format!(
                    "You withdrew this {} before it was sent. Its funds are being \
                     returned to this wallet.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::Unbondable => (
                format!(
                    "This {} could not be made: your node no longer holds a shard \
                     it would have to keep. Nothing was sent, and its funds are \
                     being returned to this wallet.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::WaitedOut => (
                format!(
                    "This {} could not be sent for too long after it was due, so it \
                     was stopped. Nothing was sent, and its funds are being returned \
                     to this wallet.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::Unfunded => (
                format!(
                    "The payment that would have started this {} did not go through, \
                     so it was stopped. Nothing was set aside, and the amount is still \
                     in this wallet's balance.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::Cancelled => (
                format!(
                    "You cancelled this {} before it was funded. Nothing was set aside for it.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::Unheld => (
                format!(
                    "This {} could not be made: nobody could be found who still holds \
                     a shard it would have to keep. Nothing was set aside for it.",
                    noun(self.kind)
                ),
                false,
            ),
            OutcomeKind::BalanceShort => (
                format!(
                    "Your balance no longer covered this {} when it was ready to be funded, \
                     so it was stopped. Nothing was set aside for it.",
                    noun(self.kind)
                ),
                false,
            ),
        };
        if linkable && self.sent {
            format!("{sentence} {LINKAGE_SENTENCE}")
        } else {
            sentence
        }
    }

    /// Whether the ending returned funds: every ending but the zero-fee
    /// claim's and those of a stake that was never funded, which held none.
    #[must_use]
    pub fn returned_funds(&self) -> bool {
        !matches!(
            self.outcome,
            OutcomeKind::EndedUnconfirmed(_)
                | OutcomeKind::Unfunded
                | OutcomeKind::Cancelled
                | OutcomeKind::Unheld
                | OutcomeKind::BalanceShort
        )
    }
}

/// Where a record's funds are once it ended without landing. A stake ends
/// its persona, so a drain returns its funds to the wallet's own balance;
/// any other record's persona keeps them for its next one.
const fn funds_back(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Post => "Its funds are being returned to this wallet.",
        RecordKind::Claim | RecordKind::Drain | RecordKind::Release => {
            "Its funds are spendable again."
        }
    }
}

/// What the user calls each kind of record.
fn noun(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Post => "stake",
        RecordKind::Claim => "reward claim",
        RecordKind::Drain => "return of staking funds",
        RecordKind::Release => "release of the stake",
    }
}

/// What a daemon's refusal means, in the user's words. Exhaustive with no
/// wildcard: a new cause does not compile until it has a sentence.
fn refusal(cause: &TerminalCause) -> std::borrow::Cow<'static, str> {
    match cause {
        TerminalCause::ConsensusRule { row } => std::borrow::Cow::Owned(format!(
            "The chain refused it under consensus rule {row}. The post was sound; \
             the chain's state did not admit it."
        )),
        // A record a pre-flip daemon refused; no daemon gives this answer
        // now, so the sentence says what happened, not what to wait for.
        TerminalCause::JoinMarketUnsupported => std::borrow::Cow::Borrowed(
            "An older node refused it: that node could not accept a stake. \
             Stake again.",
        ),
        TerminalCause::DoubleSpend => {
            std::borrow::Cow::Borrowed("The node reports that funds this used were already spent.")
        }
        TerminalCause::FeeTooLow => {
            std::borrow::Cow::Borrowed("The node refused its fee as too low.")
        }
        TerminalCause::Malformed => std::borrow::Cow::Borrowed(
            "The node refused the transaction as invalid. This is a wallet \
             fault; check for a wallet update.",
        ),
        TerminalCause::Unrecognized => std::borrow::Cow::Borrowed(
            "The node refused it for a reason this wallet does not recognise.",
        ),
    }
}

/// What the sealed scan contributes to a read.
///
/// `funding` is one map. Its keys are the live funding set and its values
/// are what those outputs still hold, so membership and amount cannot
/// disagree. `None` means the scan has produced no evidence: absence is
/// not a spend, a fully spent stake is not yet held, and what a record
/// holds cannot be read. `Some`, including an empty map, means the
/// frontier has moved off zero.
#[derive(Clone, Copy)]
pub(crate) struct ScanEvidence<'a> {
    funding: Option<&'a BTreeMap<GlobalOutputIndex, AtomicUnits>>,
    confirmed_posts: &'a BTreeSet<PCanonicalId>,
}

#[cfg(test)]
impl ScanEvidence<'static> {
    /// No scan evidence. A record past its end date reads expired.
    fn unscanned() -> Self {
        Self {
            funding: None,
            confirmed_posts: &EMPTY_CONFIRMED,
        }
    }
}

#[cfg(test)]
static EMPTY_CONFIRMED: BTreeSet<PCanonicalId> = BTreeSet::new();

/// The funding map and JoinMarket matches of one sealed scan, or the
/// absence of evidence when there is no scan or the frontier is still zero.
pub(crate) struct FundingScan {
    funding: Option<BTreeMap<GlobalOutputIndex, AtomicUnits>>,
    confirmed_posts: BTreeSet<PCanonicalId>,
}

impl FundingScan {
    /// No scan evidence. An empty map is a different state: the frontier
    /// moved and holds nothing.
    fn no_evidence() -> Self {
        Self {
            funding: None,
            confirmed_posts: BTreeSet::new(),
        }
    }

    /// `funding` is `None` when `pscan` is absent or its frontier cannot
    /// step back one block. That absence is not an empty map, and it is
    /// not read as "every input is spent".
    pub(crate) fn from_seal(pscan: Option<&PScanState>) -> Self {
        let Some(pscan) = pscan else {
            return Self::no_evidence();
        };
        if pscan
            .synced_height()
            .checked_sub_count(BlockCount::ONE)
            .is_none()
        {
            return Self::no_evidence();
        }
        let funding = pscan
            .funding_outputs()
            .iter()
            .map(|output| (output.gindex, output.amount))
            .collect();
        let confirmed_posts = pscan
            .bond_post_matches()
            .iter()
            .filter(|matched| shekyl_wire::transaction::is_join_market_post_kind(matched.post_kind))
            .map(|matched| matched.p_canonical_id)
            .collect();
        Self {
            funding: Some(funding),
            confirmed_posts,
        }
    }

    /// A moved frontier that holds no outputs. Absence from this map is a
    /// spend. This is not [`Self::no_evidence`].
    #[cfg(test)]
    fn holding_nothing() -> Self {
        Self {
            funding: Some(BTreeMap::new()),
            confirmed_posts: BTreeSet::new(),
        }
    }

    pub(crate) fn evidence(&self) -> ScanEvidence<'_> {
        ScanEvidence {
            funding: self.funding.as_ref(),
            confirmed_posts: &self.confirmed_posts,
        }
    }
}

/// Where one sealed record stands at `ledger_tip`.
///
/// Past the end date, [`end_date_disposition`] decides. A hold the scan has
/// not matched reads [`InFlightState::Held`]. A release reads
/// [`InFlightState::Expired`]: what the record holds comes back once the
/// frontier covers the end date. A settlement, and a hold the scan has
/// already matched, do not promise a return; they fall through to the
/// sealed state. With no scan
/// evidence, past the end date reads expired, because absence has not been
/// shown to be a spend. Before the end date a recorded verdict reads
/// [`InFlightState::Refused`]. A ledger with nothing scanned (`None`) has
/// reached no end date.
fn project(
    record: SealedRecord<'_>,
    ledger_tip: Option<BlockHeight>,
    evidence: ScanEvidence<'_>,
) -> InFlightState {
    let funds_return_at = end_date(record.reference_height, REFERENCE_MAX_AGE);
    if ledger_tip.is_some_and(|tip| tip >= funds_return_at) {
        match evidence.funding {
            Some(funding) => {
                match end_date_disposition(record.kind, record.reserved, record.terminal, funding) {
                    EndDateDisposition::Hold
                        if record.kind == RecordKind::Post
                            && !evidence.confirmed_posts.contains(record.persona) =>
                    {
                        return InFlightState::Held;
                    }
                    EndDateDisposition::Release(_) => {
                        return InFlightState::Expired {
                            funds_return_at,
                            cause: record.terminal,
                        };
                    }
                    EndDateDisposition::Hold | EndDateDisposition::Settled => {}
                }
            }
            None => {
                return InFlightState::Expired {
                    funds_return_at,
                    cause: record.terminal,
                };
            }
        }
    }
    if let Some(cause) = record.terminal {
        return InFlightState::Refused {
            cause,
            funds_return_at,
        };
    }
    // A post never sent can be blocked on its re-sign. The reason lives on
    // that row, and the wire still calls the state `pending`.
    if let Some(wait) = record.sign_wait {
        if !record_was_sent(record.state, record.terminal) {
            return InFlightState::Planned { wait: Some(wait) };
        }
    }
    if matches!(record.state, PendingPostState::Dispatched { .. }) {
        InFlightState::Dispatched
    } else {
        InFlightState::Pending
    }
}

/// `at` is the claimed chain count the first send was judged against; the
/// wire reports heights (`HEIGHT_SEMANTICS.md`), so it becomes the tip,
/// `count − 1`. No send is judged against an empty chain (a reference block
/// is at least six below the tip), so the empty count's `0` is unreachable.
fn tip_of(at: ChainCount) -> BlockHeight {
    at.tip().unwrap_or(BlockHeight::ZERO)
}

/// What `record` still holds (WR-Q6): the sum of its reserved inputs that
/// are still keys of the live funding map. A reserved input absent from
/// that map has been spent and contributes nothing. `Ok(None)` when the
/// scan has produced no evidence, which is not zero: an unknown amount is
/// the missing map, never a missing key.
///
/// # Errors
///
/// [`ReservedOverflow`] when the sum overflows `u64`. The inputs are the
/// wallet's own distinct outputs, so that is corrupt state; a money total
/// is never wrapped.
fn reserved_amount(
    reserved: &[GlobalOutputIndex],
    evidence: ScanEvidence<'_>,
) -> Result<Option<AtomicUnits>, ReservedOverflow> {
    let Some(funding) = evidence.funding else {
        return Ok(None);
    };
    AtomicUnits::checked_sum(
        reserved
            .iter()
            .filter_map(|gindex| funding.get(gindex).copied()),
    )
    .map(Some)
    .ok_or(ReservedOverflow)
}

/// A record's held amount overflowed `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReservedOverflow;

/// Every live record in `block`, judged at `ledger_tip` (the wallet ledger's
/// synced height, inclusive; `None` before the first block is scanned)
/// against `evidence`. `open` is how far the stake engine says an unfunded
/// stake is; one of another persona is not read.
///
/// `chain_tip` is the daemon-claimed count the send uses, when the node has
/// claimed one. A post [`first_send_ready`] at that count whose persona
/// `onion_confirmed` does not confirm reads [`InFlightState::AwaitingServe`].
/// `None` — the node is syncing, or did not answer — claims nothing is due,
/// so the stake stays [`InFlightState::Pending`].
///
/// # Errors
///
/// [`ReservedOverflow`] when a record's held amount overflows `u64`.
pub(crate) fn in_flight(
    block: &PendingPostBlock,
    ledger_tip: Option<BlockHeight>,
    evidence: ScanEvidence<'_>,
    open: Option<StakeProgress>,
    chain_tip: Option<ChainCount>,
    onion_confirmed: impl Fn(PSlot) -> bool,
) -> Result<Vec<InFlightRecord>, ReservedOverflow> {
    // The stake not yet funded, then plans (not yet signed), then the sealed
    // records.
    let unfunded = block.unfunded().map(|stake| {
        let open = open.filter(|open| open.persona == stake.persona);
        let state = match open.map(|open| (open.shards, open.phase)) {
            Some((_, OpenStakePhase::Ready { amount })) => InFlightState::Ready { amount },
            Some((shards, OpenStakePhase::Gathering { wait })) => {
                InFlightState::Gathering { shards, wait }
            }
            None => InFlightState::Gathering {
                shards: None,
                wait: None,
            },
        };
        Ok(InFlightRecord {
            kind: RecordKind::Post,
            state,
            sends: None,
            reserved: Some(AtomicUnits::ZERO),
        })
    });
    let plans = block.plans().iter().map(|plan| {
        Ok(InFlightRecord {
            kind: RecordKind::Post,
            state: InFlightState::Planned { wait: plan.wait },
            sends: None,
            reserved: reserved_amount(&plan.funding_gindexes, evidence)?,
        })
    });
    // One pass over the posts. The set is the personas the send would offer
    // now but for the onion; the sealed walk below only renames a `Pending`
    // projection that is one of them, so a re-sign wait, a terminal, or an
    // end date still wins.
    let awaiting_serve: BTreeSet<PCanonicalId> = chain_tip
        .map(|tip| {
            block
                .posts()
                .iter()
                .filter(|post| first_send_ready(post, tip) && !onion_confirmed(post.p_slot))
                .map(|post| post.persona)
                .collect()
        })
        .unwrap_or_default();
    let sealed = block.sealed_records().map(|record| {
        let state = match project(record, ledger_tip, evidence) {
            InFlightState::Pending
                if record.kind == RecordKind::Post && awaiting_serve.contains(record.persona) =>
            {
                InFlightState::AwaitingServe
            }
            state => state,
        };
        Ok(InFlightRecord {
            kind: record.kind,
            state,
            sends: match record.state {
                PendingPostState::Pending => None,
                PendingPostState::Dispatched { at, attempts } => Some(Sends {
                    first_at_height: tip_of(at),
                    attempts,
                }),
            },
            reserved: reserved_amount(record.reserved, evidence)?,
        })
    });
    unfunded.into_iter().chain(plans).chain(sealed).collect()
}

/// Stakes [`project`] reads as [`InFlightState::Held`] at `ledger_tip`.
///
/// The same classification and the same scan evidence as [`in_flight`], on
/// the ledger clock. The release's [`PendingPostBlock::held_spent_posts`]
/// still waits until the frontier covers the end date. No scan, or a
/// frontier at zero, holds nothing: an empty funding set is not a total spend.
pub(crate) fn held_spent_stakes(
    pending: &PendingPostBlock,
    pscan: Option<&PScanState>,
    ledger_tip: Option<BlockHeight>,
) -> BTreeSet<PCanonicalId> {
    let scan = FundingScan::from_seal(pscan);
    let evidence = scan.evidence();
    pending
        .sealed_records()
        .filter(|record| {
            record.kind == RecordKind::Post
                && project(*record, ledger_tip, evidence) == InFlightState::Held
        })
        .map(|record| *record.persona)
        .collect()
}

/// Every durable outcome in `block`, persona dropped.
pub(crate) fn outcomes(block: &PendingPostBlock) -> Vec<ReportedOutcome> {
    block.outcomes().iter().map(ReportedOutcome::from).collect()
}

/// Why an acknowledgement could not be read or written. An outcome that is
/// not there is not an error: [`StakeFacade::acknowledge_staking_outcome`]
/// answers `0`.
#[derive(Debug, thiserror::Error)]
pub enum AcknowledgeOutcomeError {
    /// The pending seal could not be read or written. The detail is for the
    /// log; it can name filesystem paths.
    #[error("staking state failed ({context}): {detail}")]
    State {
        /// Which step failed.
        context: &'static str,
        /// The underlying error, rendered.
        detail: String,
    },
}

#[allow(private_bounds, clippy::type_complexity)]
impl<S, D, E, R, P> StakeFacade<'_, S, D, LedgerHandle, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Engine<S, D, LedgerHandle, E, R, P, WalletFile>: Send + Sync,
{
    /// Clear every outcome of `kind`, for every persona, written at or
    /// below `through_height` (WR-Q2, ruled 2026-10-17), so `staking_info`
    /// stops reporting it. Returns how many were cleared.
    ///
    /// `through_height` is the newest ending the owner was shown, so one
    /// written after it is never cleared unseen. The caller names no persona,
    /// slot or record (WR-Q5), so an ending of a persona that is no longer
    /// active, such as an exited one, can be cleared too. Acknowledging twice
    /// clears nothing the second time; a wallet with no pending seal clears
    /// nothing and writes nothing.
    ///
    /// # Errors
    ///
    /// [`AcknowledgeOutcomeError::State`] when the pending seal cannot be
    /// read or rewritten.
    pub async fn acknowledge_staking_outcome(
        engine: Arc<RwLock<Engine<S, D, LedgerHandle, E, R, P, WalletFile>>>,
        kind: RecordKind,
        through_height: BlockHeight,
    ) -> Result<usize, AcknowledgeOutcomeError> {
        let store = engine.read().await.pending_store();
        store
            .mutate(|block| {
                let cleared = block.acknowledge_outcomes(kind, through_height);
                (cleared > 0, cleared)
            })
            .await
            .map_err(|e| AcknowledgeOutcomeError::State {
                context: "pending seal",
                detail: e.to_string(),
            })
    }
}

#[cfg(test)]
#[path = "staking_outcomes_tests.rs"]
mod tests;
