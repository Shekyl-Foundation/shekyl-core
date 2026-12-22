// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Why a daemon did not hand over a closed shard, as the wire says it.
//!
//! One vocabulary for every method that asks the daemon to fetch a shard's
//! body from a holder: the shard view answers with it (`SHARD_VIEW_FETCH.md`
//! `SV-D5`), and the handoff of `SL-D18`, `shard_show`, takes the same codes. The daemon
//! builds a [`ShardRefusal`] and sends its [`ShardRefusal::diagnostic`]; a
//! client reads the diagnostic back with [`ShardRefusal::read`]. Neither
//! side spells a code or a parameter name of its own.
//!
//! **What a failed fetch may say.** How many holders were tried, how many
//! attempts that took, and how each attempt ended, in dial order. Never who:
//! a persona's id, its onion address and the time of an attempt stay in the
//! daemon's log, because the caller has no use for them (`SF-D12`, minimal
//! disclosure). [`FetchFailed`] holds no field one could travel in, and an
//! [`AttemptOutcome`] carries no text from the failure it names.

use std::time::Duration;

use crate::errors::Diagnostic;
use crate::kinds::Height;

/// The holders the daemon tries for one shard.
const VIEW_HOLDERS: u64 = 2;
/// The fetches one holder can take: the first, and one with a fresh anchor
/// after a first 400.
const FETCHES_PER_HOLDER: u64 = 2;
/// The longest one fetch can take, in seconds: 60 to connect, 30 to send
/// the request, 30 for the reply's head, 600 for the body.
const ATTEMPT_LIMIT_SECS: u64 = 60 + 30 + 30 + 600;
/// The daemon's whole fetch budget for one shard, in seconds.
const FETCH_BUDGET_SECS: u64 = VIEW_HOLDERS * FETCHES_PER_HOLDER * ATTEMPT_LIMIT_SECS;
/// The time the reply is given on its way back, in seconds: what a holder is
/// given to send the same body, since a wallet may reach its node over Tor
/// too.
const DELIVERY_SECS: u64 = 600;

/// How long a caller waits for `shard_show` (`SL-D18`): the daemon's whole
/// fetch budget for one shard, so a caller never gives up on a fetch the
/// daemon is still allowed to finish, and then the reply's delivery. That is
/// 48 minutes and 10, inside the hour after which a channel with no record
/// on it closes (`shekyl_rpc_stream::RECORD_IDLE`). That hour counts from
/// the last record the session received, so a handoff sent on a session
/// already quiet can be cut off sooner, and is then asked for again
/// (`RPC_CHANNEL.md` §6.3).
///
/// The figures are the node's `VIEW_BUDGET` and the fetch client's
/// `Timeouts::DEFAULT`, which this crate may not reach
/// (`check_p_fetch_dep_cut.py`); `shekyl-node`, which sees them all, holds
/// this value equal to them and below the idle. Nothing else is waited for:
/// a handoff the node cannot start at once is refused ([`codes::BOUND`]).
pub const SHARD_SHOW_WAIT: Duration = Duration::from_secs(FETCH_BUDGET_SECS + DELIVERY_SECS);

/// How long a caller waits for `shard_fetch`: the same fetch budget, and
/// then the time any small answer is given
/// ([`CALL_WITHIN`](crate::method::CALL_WITHIN)), since the answer is the
/// shard's view and not its body.
pub const SHARD_FETCH_WAIT: Duration =
    Duration::from_secs(FETCH_BUDGET_SECS + crate::method::CALL_WITHIN.as_secs());

/// The dotted codes (`INPUT_GRAMMAR.md` IG-Q86).
pub mod codes {
    /// The shard is still filling, or lies past the tip.
    pub const OPEN: &str = "shard.open";
    /// The shard is closed and the chain can still undo the block that
    /// closed it. No holder owes its body yet.
    pub const UNFINAL: &str = "shard.unfinal";
    /// The shard is final and no bonded persona holds it.
    pub const UNHELD: &str = "shard.unheld";
    /// The shard is final, holders were tried, and none of them served it.
    pub const UNAVAILABLE: &str = "shard.unavailable";
    /// This node runs with Tor off and has no client to fetch a shard
    /// through (IG-Q90).
    pub const TOR_OFF: &str = "shard.tor-off";
    /// This node runs with Tor on, and its own Tor is down. Nobody was
    /// dialled, so no holder is blamed for it.
    pub const TOR_DOWN: &str = "shard.tor-down";
    /// This node is further behind the chain than a holder allows a
    /// request's anchor to be. Nobody was dialled, so no holder is blamed
    /// for it, and the shard's state was not read from the stale tip.
    pub const BEHIND: &str = "shard.behind";
    /// As many shard fetches are running as may run at once for this
    /// call, under class `OverResourceBound`: a bound, not one of the
    /// shard's states. The bounded callers share one fetch (IG-Q90), and
    /// one handoff runs at a time, whoever asks. The `bound` parameter is
    /// the figure met.
    pub const BOUND: &str = "bound.shard";
}

/// How one attempt to fetch a shard from one holder ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptOutcome {
    /// The holder, or the way to it, did not answer in time.
    Timeout,
    /// Tor could not connect to the holder.
    Unreachable,
    /// The connection ended before the whole reply arrived.
    CutShort,
    /// This node's own Tor was lost while the fetch ran, so it stopped with
    /// this attempt. It says nothing about the holder. A Tor that was down
    /// before any dial is [`ShardRefusal::TorDown`].
    TorDown,
    /// The holder answered that it does not have the shard (404).
    Missing,
    /// The holder refused the request as invalid (400). From this daemon's
    /// own client that means the anchor height it sent lies outside the
    /// holder's window: our chain and the holder's are out of step.
    Refused,
    /// The holder answered that it cannot serve right now (503).
    Faulted,
    /// The holder sent the shard and declined to sign for it.
    Unsigned,
    /// The reply was not in the form the protocol rules.
    Malformed,
    /// The signature on the reply does not verify under the holder's key.
    BadCountersignature,
    /// The signed reply holds other bytes than the chain records for the
    /// shard.
    Mismatch,
}

impl AttemptOutcome {
    /// Every outcome.
    pub const ALL: [Self; 11] = [
        Self::Timeout,
        Self::Unreachable,
        Self::CutShort,
        Self::TorDown,
        Self::Missing,
        Self::Refused,
        Self::Faulted,
        Self::Unsigned,
        Self::Malformed,
        Self::BadCountersignature,
        Self::Mismatch,
    ];

    /// The word on the wire.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Unreachable => "unreachable",
            Self::CutShort => "cut-short",
            Self::TorDown => "tor-down",
            Self::Missing => "missing",
            Self::Refused => "refused",
            Self::Faulted => "faulted",
            Self::Unsigned => "unsigned",
            Self::Malformed => "malformed",
            Self::BadCountersignature => "bad-countersignature",
            Self::Mismatch => "mismatch",
        }
    }

    /// The outcome a wire word names, if it names one.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|outcome| outcome.word() == word)
    }

    /// What happened, in words a person reads.
    const fn phrase(self) -> &'static str {
        match self {
            Self::Timeout => "no answer in time",
            Self::Unreachable => "could not be reached",
            Self::CutShort => "the connection was cut",
            Self::TorDown => "this node's own Tor was lost",
            Self::Missing => "did not have the shard",
            Self::Refused => "refused the request (our chain and its chain disagree)",
            Self::Faulted => "had a fault of its own",
            Self::Unsigned => "would not sign for the shard",
            Self::Malformed => "sent a reply that could not be read",
            Self::BadCountersignature => "sent a signature that did not verify",
            Self::Mismatch => "sent data that does not match the chain",
        }
    }
}

/// A fetch that tried holders and got no shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchFailed {
    holders: usize,
    outcomes: Vec<AttemptOutcome>,
}

impl FetchFailed {
    /// `holders` distinct holders, tried in the attempts `outcomes` lists in
    /// dial order. A holder dialled again is one holder and two attempts.
    ///
    /// `None` when the two contradict: a fetch that failed tried somebody,
    /// and every holder tried took an attempt.
    #[must_use]
    pub fn new(holders: usize, outcomes: Vec<AttemptOutcome>) -> Option<Self> {
        (1..=outcomes.len())
            .contains(&holders)
            .then_some(Self { holders, outcomes })
    }

    /// How many holders were tried.
    #[must_use]
    pub const fn holders(&self) -> usize {
        self.holders
    }

    /// How many attempts that took: a redial of one holder is another.
    #[must_use]
    pub fn attempts(&self) -> usize {
        self.outcomes.len()
    }

    /// How each attempt ended, in dial order.
    #[must_use]
    pub fn outcomes(&self) -> &[AttemptOutcome] {
        &self.outcomes
    }

    /// The one line a person reads: both numbers, then each way an attempt
    /// ended, in the order it was first met. One that ended several attempts
    /// is said once, with how many.
    #[must_use]
    pub fn summary(&self) -> String {
        let count =
            |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        let mut ends: Vec<(AttemptOutcome, usize)> = Vec::new();
        for outcome in &self.outcomes {
            match ends.iter_mut().find(|(met, _)| met == outcome) {
                Some((_, times)) => *times += 1,
                None => ends.push((*outcome, 1)),
            }
        }
        let ends = ends
            .into_iter()
            .map(|(outcome, times)| match times {
                1 => outcome.phrase().to_owned(),
                times => format!("{} ({times} times)", outcome.phrase()),
            })
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "{} tried in {}: {ends}",
            count(self.holders, "holder", "holders"),
            count(self.attempts(), "attempt", "attempts"),
        )
    }
}

/// Why a shard was not handed over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShardRefusal {
    /// The shard is still filling, or lies past the tip. `remaining` is how
    /// many archival bytes the open shard still needs when `id` *is* the
    /// open shard; `None` for an id beyond it.
    Open {
        id: u64,
        open: u64,
        remaining: Option<u64>,
    },
    /// The shard closed at `closing_height`, is final from `final_height`,
    /// and the chain stands at `height`, below it. Nothing was dialled.
    Unfinal {
        id: u64,
        closing_height: Height,
        final_height: Height,
        height: Height,
    },
    /// The shard is final and nobody is bonded to it. Nothing was dialled.
    Unheld { id: u64 },
    /// The shard is final, and no holder tried served it this time.
    Unavailable { id: u64, failed: FetchFailed },
    /// This node runs with Tor off.
    TorOff,
    /// This node's own Tor is down. Nothing was dialled.
    TorDown,
    /// This node's chain ends at `height` and the best chain it has verified
    /// ends at `target`, further ahead than a holder allows a request's
    /// anchor to lag. Every holder would refuse the request, so nothing was
    /// dialled, and nothing was read from the stale tip.
    Behind { height: Height, target: Height },
}

/// The separator of the `outcomes` parameter. No outcome word holds one.
const OUTCOME_SEPARATOR: &str = ",";

impl ShardRefusal {
    /// The dotted code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Open { .. } => codes::OPEN,
            Self::Unfinal { .. } => codes::UNFINAL,
            Self::Unheld { .. } => codes::UNHELD,
            Self::Unavailable { .. } => codes::UNAVAILABLE,
            Self::TorOff => codes::TOR_OFF,
            Self::TorDown => codes::TOR_DOWN,
            Self::Behind { .. } => codes::BEHIND,
        }
    }

    /// The sentence a person reads.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Open {
                id,
                remaining: Some(remaining),
                ..
            } => format!("shard {id} is still filling: {remaining} archival bytes to close"),
            Self::Open {
                id,
                open,
                remaining: None,
            } => format!("shard {id} does not exist yet: shard {open} is the one filling"),
            Self::Unfinal {
                id,
                closing_height,
                final_height,
                height,
            } => format!(
                "shard {id} closed at block {} and becomes final at block {}; the chain is at \
                 block {}",
                closing_height.0, final_height.0, height.0
            ),
            Self::Unheld { id } => format!("shard {id} is final and nobody holds it yet"),
            Self::Unavailable { id, failed } => {
                format!("shard {id} could not be fetched: {}", failed.summary())
            }
            Self::TorOff => {
                "this node runs with Tor off and has no client to fetch a shard through".to_owned()
            }
            Self::TorDown => {
                "this node's own Tor is not running, so it could not fetch the shard".to_owned()
            }
            Self::Behind { height, target } => format!(
                "this node is still synchronizing: it is at block {} and the chain is at block \
                 {}, so no holder was asked for the shard",
                height.0, target.0
            ),
        }
    }

    /// The diagnostic the daemon sends.
    #[must_use]
    pub fn diagnostic(&self) -> Diagnostic {
        let diagnostic = Diagnostic::new(self.code(), self.message());
        match self {
            Self::Open {
                id,
                open,
                remaining,
            } => {
                let diagnostic = diagnostic
                    .param("id", id.to_string())
                    .param("open", open.to_string());
                match remaining {
                    Some(remaining) => diagnostic.param("remaining", remaining.to_string()),
                    None => diagnostic,
                }
            }
            Self::Unfinal {
                id,
                closing_height,
                final_height,
                height,
            } => diagnostic
                .param("id", id.to_string())
                .param("closing_height", closing_height.0.to_string())
                .param("final_height", final_height.0.to_string())
                .param("height", height.0.to_string()),
            Self::Unheld { id } => diagnostic.param("id", id.to_string()),
            Self::Unavailable { id, failed } => diagnostic
                .param("id", id.to_string())
                .param("holders", failed.holders().to_string())
                .param("attempts", failed.attempts().to_string())
                .param(
                    "outcomes",
                    failed
                        .outcomes()
                        .iter()
                        .map(|outcome| outcome.word())
                        .collect::<Vec<_>>()
                        .join(OUTCOME_SEPARATOR),
                ),
            Self::TorOff | Self::TorDown => diagnostic,
            Self::Behind { height, target } => diagnostic
                .param("height", height.0.to_string())
                .param("target", target.0.to_string()),
        }
    }

    /// The refusal a daemon's diagnostic carries. `None` when its code is
    /// not one of [`codes`], or its parameters are not the ones that code
    /// carries: the daemon broke the contract, and no state is guessed.
    #[must_use]
    pub fn read(diagnostic: &Diagnostic) -> Option<Self> {
        let text = |name: &str| diagnostic.parameter.get(name).map(String::as_str);
        let number = |name: &str| text(name)?.parse::<u64>().ok();
        let count = |name: &str| text(name)?.parse::<usize>().ok();
        match diagnostic.code.as_str() {
            codes::OPEN => Some(Self::Open {
                id: number("id")?,
                open: number("open")?,
                remaining: match text("remaining") {
                    Some(_) => Some(number("remaining")?),
                    None => None,
                },
            }),
            codes::UNFINAL => Some(Self::Unfinal {
                id: number("id")?,
                closing_height: Height(number("closing_height")?),
                final_height: Height(number("final_height")?),
                height: Height(number("height")?),
            }),
            codes::UNHELD => Some(Self::Unheld { id: number("id")? }),
            codes::UNAVAILABLE => {
                let outcomes = text("outcomes")?
                    .split(OUTCOME_SEPARATOR)
                    .map(AttemptOutcome::of_word)
                    .collect::<Option<Vec<_>>>()?;
                if count("attempts")? != outcomes.len() {
                    return None;
                }
                Some(Self::Unavailable {
                    id: number("id")?,
                    failed: FetchFailed::new(count("holders")?, outcomes)?,
                })
            }
            codes::TOR_OFF => Some(Self::TorOff),
            codes::TOR_DOWN => Some(Self::TorDown),
            codes::BEHIND => Some(Self::Behind {
                height: Height(number("height")?),
                target: Height(number("target")?),
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed() -> FetchFailed {
        FetchFailed::new(
            2,
            vec![
                AttemptOutcome::Timeout,
                AttemptOutcome::Timeout,
                AttemptOutcome::Missing,
            ],
        )
        .expect("two holders, three attempts")
    }

    fn every_refusal() -> Vec<ShardRefusal> {
        vec![
            ShardRefusal::Open {
                id: 4,
                open: 4,
                remaining: Some(10),
            },
            ShardRefusal::Open {
                id: 9,
                open: 4,
                remaining: None,
            },
            ShardRefusal::Unfinal {
                id: 0,
                closing_height: Height(868),
                final_height: Height(1_588),
                height: Height(947),
            },
            ShardRefusal::Unheld { id: 3 },
            ShardRefusal::Unavailable {
                id: 3,
                failed: failed(),
            },
            ShardRefusal::TorOff,
            ShardRefusal::TorDown,
            ShardRefusal::Behind {
                height: Height(3_096),
                target: Height(9_412),
            },
        ]
    }

    /// What the daemon sends is what a client reads, for every refusal.
    /// Red edit: drop a parameter, or fold two codes.
    #[test]
    fn every_refusal_reads_back_from_its_diagnostic() {
        for refusal in every_refusal() {
            let sent = refusal.diagnostic();
            assert_eq!(sent.code, refusal.code());
            assert_eq!(ShardRefusal::read(&sent), Some(refusal));
        }
    }

    /// The wire form, by hand.
    #[test]
    fn a_failed_fetch_says_how_many_holders_how_many_attempts_and_how_each_ended() {
        let sent = ShardRefusal::Unavailable {
            id: 3,
            failed: failed(),
        }
        .diagnostic();
        assert_eq!(
            serde_json::to_value(sent).unwrap(),
            serde_json::json!({
                "code": "shard.unavailable",
                "parameter": {
                    "id": "3",
                    "holders": "2",
                    "attempts": "3",
                    "outcomes": "timeout,timeout,missing",
                },
                "message": "shard 3 could not be fetched: 2 holders tried in 3 attempts: no \
                            answer in time (2 times); did not have the shard",
            })
        );
    }

    #[test]
    fn an_unfinal_shard_names_all_three_heights() {
        let sent = ShardRefusal::Unfinal {
            id: 0,
            closing_height: Height(868),
            final_height: Height(1_588),
            height: Height(947),
        }
        .diagnostic();
        assert_eq!(
            serde_json::to_value(sent).unwrap(),
            serde_json::json!({
                "code": "shard.unfinal",
                "parameter": {
                    "id": "0",
                    "closing_height": "868",
                    "final_height": "1588",
                    "height": "947",
                },
                "message": "shard 0 closed at block 868 and becomes final at block 1588; the \
                            chain is at block 947",
            })
        );
    }

    #[test]
    fn each_word_names_one_outcome_and_fits_the_list() {
        let mut words = std::collections::BTreeSet::new();
        for outcome in AttemptOutcome::ALL {
            assert!(words.insert(outcome.word()), "{outcome:?} shares a word");
            assert_eq!(AttemptOutcome::of_word(outcome.word()), Some(outcome));
            assert!(!outcome.word().contains(OUTCOME_SEPARATOR), "{outcome:?}");
        }
        assert_eq!(AttemptOutcome::of_word("asleep"), None);
    }

    /// A reply whose numbers contradict its list, or that names an outcome
    /// this build does not know, is refused rather than shown in part.
    #[test]
    fn a_refusal_that_contradicts_itself_is_not_read() {
        let sent = ShardRefusal::Unavailable {
            id: 3,
            failed: failed(),
        }
        .diagnostic();
        for (name, value) in [
            ("attempts", "4"),
            ("holders", "4"),
            ("holders", "0"),
            ("outcomes", "timeout,timeout,asleep"),
            ("outcomes", ""),
            ("id", "-3"),
        ] {
            let edited = sent.clone().param(name, value);
            assert_eq!(ShardRefusal::read(&edited), None, "{name}={value}");
        }
        assert_eq!(
            ShardRefusal::read(&Diagnostic::new("shard.unfinal", "no heights")),
            None
        );
        assert_eq!(
            ShardRefusal::read(&Diagnostic::new("block.missing", "another subject")),
            None
        );
    }

    /// The list keeps every attempt; the sentence says each way one ended
    /// once. Red edit: join one phrase for each attempt, or count only
    /// attempts that follow each other.
    #[test]
    fn a_repeated_failure_is_said_once_with_its_count() {
        use AttemptOutcome::{Missing, Timeout};
        let failed = FetchFailed::new(2, vec![Timeout, Missing, Timeout, Timeout]).unwrap();
        assert_eq!(
            failed.summary(),
            "2 holders tried in 4 attempts: no answer in time (3 times); did not have the shard"
        );
        assert_eq!(failed.outcomes(), [Timeout, Missing, Timeout, Timeout]);
    }

    #[test]
    fn a_failed_fetch_tried_somebody() {
        assert_eq!(FetchFailed::new(0, Vec::new()), None);
        assert_eq!(FetchFailed::new(1, Vec::new()), None);
        assert_eq!(FetchFailed::new(2, vec![AttemptOutcome::Refused]), None);
        let one = FetchFailed::new(1, vec![AttemptOutcome::Refused]).unwrap();
        assert_eq!(
            one.summary(),
            "1 holder tried in 1 attempt: refused the request (our chain and its chain disagree)"
        );
    }
}
