// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! How a sealed staking record ends, and what the wallet reports before
//! the release writes that ending (`WALLET_RPC_STAKING_OUTCOMES.md`).
//!
//! One judge names where a record stands: [`Judge::judge`] returns a
//! [`Verdict`]. Its evidence is the saved staking scan, and its only clock
//! is that scan's frontier (ruled 2026-12-31: one end-date judge). The
//! release removes what the judge calls [`Verdict::Ended`], the held
//! query names what it calls [`Verdict::Held`], and the read reports the
//! same verdicts. The wallet ledger, which can be ahead of the scan, only
//! tells a record still [`Verdict::Open`] past its end date (`confirming`)
//! from one before it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use shekyl_types::{BlockCount, BlockHeight, GlobalOutputIndex, PCanonicalId};
use shekyl_units::AtomicUnits;

use super::{PendingBondPost, PendingPostBlock, PendingPostState, TerminalCause};

/// Which kind of pending record an outcome is about. Public, unlike the
/// seal classifier's private kind: the seal methods still choose the kind,
/// and this one only names it in an outcome.
#[derive(
    Clone,
    Copy,
    Debug,
    Serialize,
    Deserialize,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    postcard_schema::Schema,
)]
pub enum RecordKind {
    /// A bond post (a stake).
    Post,
    /// An emission claim.
    Claim,
    /// A `P`→principal drain.
    Drain,
    /// A terminal `Release` exit.
    Release,
}

/// How a pending record ended without landing (WR-Q2). A record that landed
/// leaves no outcome: confirmation and settlement are the ordinary paths.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub enum OutcomeKind {
    /// A terminal verdict was seen and the record reached its end date
    /// without landing. Its reservation was returned.
    Rejected(TerminalCause),
    /// The end date passed with every reserved input still live: the
    /// transaction never landed. Its reservation was returned.
    Expired,
    /// The end date passed for a record that reserves no inputs (the Q11
    /// zero-fee emission claim), whose landing the scan cannot see. Nothing
    /// was held. A terminal verdict does not make it `Rejected`, because a
    /// daemon can relay what it refused and the scan could not tell; the
    /// cause, if one was recorded, is kept so its sentence can be shown.
    EndedUnconfirmed(Option<TerminalCause>),
    /// The end date passed with the record's reserved inputs partly spent
    /// by another transaction. Nothing outside the wallet can spend `P`'s
    /// outputs, so this is a wallet bug or a compromised key. The unspent
    /// rest was returned.
    SpentElsewhere,
    /// The owner withdrew a planned stake before it was signed (v15).
    /// Nothing was sent; the persona's funding is drained to the principal.
    Withdrawn,
    /// A planned stake's shards could no longer be bonded: the wallet's node
    /// had discarded their bodies (v15). Nothing was sent; the persona's
    /// funding is drained to the principal.
    Unbondable,
    /// A planned stake could still not be signed when its maximum wait from
    /// its due block passed (v15). Nothing was sent; the persona's funding
    /// is drained to the principal.
    WaitedOut,
    /// The send that funds a planned stake could no longer land
    /// (`SINGLE_STAKE_ENTRY.md` SV-Q2). Nothing reached the persona, so
    /// nothing is drained, and its slot retires.
    Unfunded,
    /// The owner cancelled a stake before it was funded (v24). Nothing was
    /// set aside for it.
    Cancelled,
    /// A stake ended before it was funded because nobody serves a shard it
    /// names (v24). Nothing was set aside for it.
    Unheld,
    /// A stake ended before it was funded because the balance no longer
    /// covered it once its shards were held (v24). Nothing was set aside for
    /// it.
    BalanceShort,
}

/// The durable last outcome for one `(kind, persona)` (WR-Q2).
///
/// Written just before the save that removes the record, in the wallet's own
/// file for endings ([`super::StakingOutcomes`]). A later ending of the
/// same kind for the same persona replaces it, and so does that persona's
/// next admitted seal of the kind, and so does an acknowledgement. A
/// `spent_elsewhere`
/// outcome is the exception: neither another kind of ending nor a new seal
/// touches it, and only an acknowledgement clears it, so the two endings sit
/// side by side.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, postcard_schema::Schema)]
pub struct StakingOutcome {
    /// The record kind that ended.
    pub kind: RecordKind,
    /// The persona whose record ended.
    pub persona: PCanonicalId,
    /// How it ended.
    pub outcome: OutcomeKind,
    /// The tip height when the outcome was written.
    pub at_height: BlockHeight,
    /// Whether the record's bytes may have reached a daemon: its state
    /// reached `Dispatched`, which is sealed *before* the first send, or a
    /// daemon answered it with a terminal verdict. A first send that died in
    /// transport still counts, the same "maybe sent" reading as
    /// `Dispatched` itself, so the linkage sentence errs toward warning.
    /// Only a sent record published its inputs' key images, so only its
    /// ending carries that sentence (WR-Q5); a post that reached its end
    /// date before it was due was never seen.
    pub sent: bool,
}

impl std::fmt::Debug for StakingOutcome {
    /// Redacted for the same reason as [`super::PendingBondPost`]: an outcome
    /// ties a persona to an ending, which is `P`-side history.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StakingOutcome(<redacted outcome>)")
    }
}

/// A record's end date: the last height at which a block can include its
/// transaction, `reference_height + max_age`, inclusive. Past it, every
/// daemon refuses the reference as too old, on every chain.
///
/// `max_age` is the consensus `FCMP_REFERENCE_BLOCK_MAX_AGE`, passed by the
/// caller, which also pins it (WR-Q3's invariant: the end date assumes the
/// limit never rises). Saturating: an overflowing end date never arrives,
/// which only holds funds longer.
#[must_use]
pub const fn end_date(reference_height: BlockHeight, max_age: BlockCount) -> BlockHeight {
    reference_height.saturating_add(max_age)
}

/// Whether an output is still in the live funding set.
///
/// The release path answers with the index set it already walks. The
/// staking read answers with the amount map: an output it still holds is
/// a key, and the value is what that output is worth. Membership is that
/// one question, so the read cannot treat an output as live and as holding
/// nothing.
pub trait LiveFunding {
    /// Whether `gindex` is still unspent in this funding view.
    fn contains_output(&self, gindex: &GlobalOutputIndex) -> bool;
}

impl LiveFunding for BTreeSet<GlobalOutputIndex> {
    fn contains_output(&self, gindex: &GlobalOutputIndex) -> bool {
        self.contains(gindex)
    }
}

impl LiveFunding for BTreeMap<GlobalOutputIndex, AtomicUnits> {
    fn contains_output(&self, gindex: &GlobalOutputIndex) -> bool {
        self.contains_key(gindex)
    }
}

/// Whether a record reserves inputs and every one of them has left the
/// live funding set. An empty reservation is not spent: `all` would be
/// vacuously true, and a zero-fee claim would retire the moment it sealed.
#[must_use]
pub fn every_reserved_spent(reserved: &[GlobalOutputIndex], live: &impl LiveFunding) -> bool {
    !reserved.is_empty() && reserved.iter().all(|g| !live.contains_output(g))
}

/// Where one sealed record stands, as the end-date judge reads the saved
/// staking scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not shown to have landed, and the scan has not reached its end date,
    /// or there is no scan yet: the transaction may still land, or may
    /// already have landed in a block the scan has not reached. The read
    /// calls it `confirming` once the wallet ledger is past the end date.
    Open,
    /// The scan shows it landed: a stake's post matched, or every input a
    /// claim, drain, or exit reserved spent. This does not wait for the end
    /// date. The record is retired, with no outcome.
    Landed,
    /// A stake whose every reserved input is spent with no match seen, and
    /// the scan is past its end date. It is kept, so a stake that did land
    /// keeps its slot, and the integrity alarm names it.
    Held,
    /// The scan is past its end date and the record did not land. The
    /// release writes this outcome and frees the reservation.
    Ended(OutcomeKind),
}

/// One sealed record as the judge reads it. The owner's records and the
/// pending block's are different structs; both become this.
#[derive(Clone, Copy)]
pub struct Judged<'a> {
    /// Which staking action the record carries.
    pub kind: RecordKind,
    /// The persona it is bound to.
    pub persona: &'a PCanonicalId,
    /// The FCMP++ reference the bytes were proved against; the end date
    /// follows from it.
    pub reference_height: BlockHeight,
    /// A terminal verdict's cause, once one has been recorded.
    pub terminal: Option<TerminalCause>,
    /// The inputs the record reserves.
    pub reserved: &'a [GlobalOutputIndex],
}

impl<'a> From<SealedRecord<'a>> for Judged<'a> {
    fn from(record: SealedRecord<'a>) -> Self {
        Self {
            kind: record.kind,
            persona: record.persona,
            reference_height: record.reference_height,
            terminal: record.terminal,
            reserved: record.reserved,
        }
    }
}

impl std::fmt::Debug for Judged<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Judged")
            .field("kind", &self.kind)
            .field("persona", &"<redacted>")
            .field("reference_height", &self.reference_height)
            .field("terminal", &self.terminal)
            .field("reserved", &self.reserved.len())
            .finish()
    }
}

/// The end-date judge: the saved staking scan, asked about one record.
/// The wallet's one implementation lives with that scan's evidence in the
/// engine, which knows the consensus reference age and which posts join
/// the market. This crate only applies verdicts.
pub trait Judge {
    /// Where `record` stands.
    fn judge(&self, record: Judged<'_>) -> Verdict;
}

/// Whether the record's bytes may have reached a daemon. `Dispatched` is
/// sealed before the first send, and a terminal verdict is a daemon's
/// answer, so either one counts. A send that died in transport still
/// counts: the linkage sentence errs toward warning.
#[must_use]
pub fn record_was_sent(state: PendingPostState, terminal: Option<TerminalCause>) -> bool {
    matches!(state, PendingPostState::Dispatched { .. }) || terminal.is_some()
}

/// One live sealed record, borrowed. Not persisted: the four record structs
/// stay the postcard layout, and this view is how a walk sees them as one
/// family.
#[derive(Clone, Copy)]
pub struct SealedRecord<'a> {
    /// Which staking action the record carries.
    pub kind: RecordKind,
    /// The persona it is bound to.
    pub persona: &'a PCanonicalId,
    /// Whether it has been handed to a daemon.
    pub state: PendingPostState,
    /// The FCMP++ reference the bytes were proved against.
    pub reference_height: BlockHeight,
    /// A terminal verdict's cause, once one has been recorded.
    pub terminal: Option<TerminalCause>,
    /// The inputs the record reserves.
    pub reserved: &'a [GlobalOutputIndex],
    /// The signed transaction, as sealed: every offer of the record sends
    /// exactly these bytes.
    pub tx_bytes: &'a [u8],
    /// Why a post never sent could not be signed again. Only a bond post
    /// carries one; the other kinds are `None`.
    pub sign_wait: Option<super::PlanWait>,
}

impl std::fmt::Debug for SealedRecord<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedRecord")
            .field("kind", &self.kind)
            .field("persona", &"<redacted>")
            .field("state", &self.state)
            .field("reference_height", &self.reference_height)
            .field("terminal", &self.terminal)
            .field("reserved", &self.reserved.len())
            .field("sign_wait", &self.sign_wait)
            .finish()
    }
}

impl PendingPostBlock {
    /// Every live record, posts then claims then drains then exits.
    pub fn sealed_records(&self) -> impl Iterator<Item = SealedRecord<'_>> + '_ {
        let posts = self.posts.iter().map(|record| SealedRecord {
            kind: RecordKind::Post,
            persona: &record.persona,
            state: record.state,
            reference_height: record.reference_height,
            terminal: record.terminal,
            reserved: record.funding_gindexes.as_slice(),
            tx_bytes: &record.tx_bytes,
            sign_wait: record.wait,
        });
        let claims = self.claims.iter().map(|record| SealedRecord {
            kind: RecordKind::Claim,
            persona: &record.persona,
            state: record.state,
            reference_height: record.reference_height,
            terminal: record.terminal,
            reserved: record.spent_gindexes.as_slice(),
            tx_bytes: &record.tx_bytes,
            sign_wait: None,
        });
        let drains = self.drains.iter().map(|record| SealedRecord {
            kind: RecordKind::Drain,
            persona: &record.persona,
            state: record.state,
            reference_height: record.reference_height,
            terminal: record.terminal,
            reserved: record.funding_gindexes.as_slice(),
            tx_bytes: &record.tx_bytes,
            sign_wait: None,
        });
        let releases = self.releases.iter().map(|record| SealedRecord {
            kind: RecordKind::Release,
            persona: &record.persona,
            state: record.state,
            reference_height: record.reference_height,
            terminal: record.terminal,
            reserved: record.funding_gindexes.as_slice(),
            tx_bytes: &record.tx_bytes,
            sign_wait: None,
        });
        posts.chain(claims).chain(drains).chain(releases)
    }

    /// The durable outcomes. A `(kind, persona)` has one entry, except
    /// `spent_elsewhere`, which can sit beside a later ending of the same
    /// pair (see `Self::replace_outcome`).
    pub fn outcomes(&self) -> &[StakingOutcome] {
        &self.outcomes
    }

    /// Posts `judge` calls [`Verdict::Held`]: every reserved input gone, no
    /// match, and the scan past the end date. The release keeps them. A
    /// post whose match the scan has seen is [`Verdict::Landed`], the
    /// dispatch tick's to retire.
    pub fn held_spent_posts<'a, J: Judge>(
        &'a self,
        judge: &'a J,
    ) -> impl Iterator<Item = &'a PendingBondPost> + 'a {
        self.posts.iter().filter(move |post| {
            judge.judge(Judged {
                kind: RecordKind::Post,
                persona: &post.persona,
                reference_height: post.reference_height,
                terminal: post.terminal,
                reserved: &post.funding_gindexes,
            }) == Verdict::Held
        })
    }

    /// A new seal or a new ending of `kind` for `persona` replaces its last
    /// outcome, except `spent_elsewhere`: that one is an integrity signal and
    /// clears only on acknowledgement, so it can sit beside the later ending.
    pub(super) fn replace_outcome(&mut self, kind: RecordKind, persona: &PCanonicalId) {
        self.outcomes.retain(|outcome| {
            !(outcome.kind == kind && &outcome.persona == persona)
                || outcome.outcome == OutcomeKind::SpentElsewhere
        });
    }
}

#[cfg(test)]
mod tests {
    use shekyl_types::{
        BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot,
    };

    use super::super::*;

    const TEST_REFERENCE: BlockHeight = BlockHeight::from_raw(5_000);
    const TEST_MAX_AGE: BlockCount = BlockCount::from_raw(100);
    const TEST_END: BlockHeight = BlockHeight::from_raw(5_100);

    fn gindexes(v: &[u64]) -> Vec<GlobalOutputIndex> {
        v.iter().copied().map(GlobalOutputIndex::from_raw).collect()
    }

    fn live(v: &[u64]) -> std::collections::BTreeSet<GlobalOutputIndex> {
        v.iter().copied().map(GlobalOutputIndex::from_raw).collect()
    }

    fn post(persona_byte: u8, funding: &[u64]) -> PendingBondPost {
        PendingBondPost {
            wait: None,
            p_slot: PSlot::from_raw(0),
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xAB; 16],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(1_000),
            funded_through: BlockHeight::from_raw(1_000),
            funding_gindexes: gindexes(funding),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    fn claim(persona_byte: u8, fee: &[u64]) -> PendingEmissionClaim {
        PendingEmissionClaim {
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xCD; 16],
            spent_gindexes: gindexes(fee),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    fn drain(persona_byte: u8, funding: &[u64]) -> PendingDrain {
        PendingDrain {
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xDE; 16],
            funding_gindexes: gindexes(funding),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    fn release(persona_byte: u8, funding: &[u64]) -> PendingRelease {
        PendingRelease {
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            tx_bytes: vec![0xEB; 16],
            funding_gindexes: gindexes(funding),
            state: PendingPostState::Pending,
            reference_height: TEST_REFERENCE,
            terminal: None,
        }
    }

    fn ending(kind: RecordKind, persona_byte: u8, outcome: OutcomeKind) -> StakingOutcome {
        StakingOutcome {
            kind,
            persona: PCanonicalId::from_bytes([persona_byte; 32]),
            outcome,
            at_height: TEST_END,
            sent: true,
        }
    }

    /// A judge that gives each persona (by its first byte) the verdict the
    /// test names, and [`Verdict::Open`] to any other. This crate applies
    /// verdicts; the engine's judge decides them, and its tests pin how
    /// (engine-core's `pscan::end_date` judge tests).
    struct Says(std::collections::BTreeMap<u8, Verdict>);

    impl Judge for Says {
        fn judge(&self, record: Judged<'_>) -> Verdict {
            self.0
                .get(&record.persona.to_bytes()[0])
                .copied()
                .unwrap_or(Verdict::Open)
        }
    }

    fn says(verdicts: &[(u8, Verdict)]) -> Says {
        Says(verdicts.iter().copied().collect())
    }

    const EXPIRED: Verdict = Verdict::Ended(OutcomeKind::Expired);

    /// An empty reservation is not a total spend: `all` would be vacuously
    /// true, and a zero-fee claim would settle the moment it sealed.
    #[test]
    fn an_empty_reservation_is_not_a_total_spend() {
        assert!(!every_reserved_spent(&[], &live(&[])));
        assert!(every_reserved_spent(&gindexes(&[1]), &live(&[])));
        assert!(!every_reserved_spent(&gindexes(&[1, 2]), &live(&[2])));
    }

    #[test]
    fn the_end_date_is_reference_plus_max_age_inclusive() {
        assert_eq!(end_date(TEST_REFERENCE, TEST_MAX_AGE), TEST_END);
        assert_eq!(
            end_date(BlockHeight::from_raw(u64::MAX - 1), TEST_MAX_AGE),
            BlockHeight::from_raw(u64::MAX),
            "an overflowing end date saturates: it never arrives, which only holds funds longer"
        );
    }

    /// The pending file is kept for every record still in it, and not for
    /// an ending (the stake rows: `plan_block_tests`, `unfunded::tests`,
    /// `slashed_exit::tests`).
    /// Red edit: count `outcomes` in `has_live_entry`.
    #[test]
    fn every_record_keeps_the_pending_file_and_an_ending_does_not() {
        let kept = |parts: PendingPostParts| PendingPostBlock::from_parts(parts).has_live_entry();
        assert!(!PendingPostBlock::empty().has_live_entry());
        assert!(kept(PendingPostParts {
            posts: vec![post(0x50, &[1])],
            ..PendingPostParts::default()
        }));
        assert!(kept(PendingPostParts {
            claims: vec![claim(0x50, &[])],
            ..PendingPostParts::default()
        }));
        assert!(kept(PendingPostParts {
            drains: vec![drain(0x50, &[1])],
            ..PendingPostParts::default()
        }));
        assert!(kept(PendingPostParts {
            releases: vec![release(0x50, &[1])],
            ..PendingPostParts::default()
        }));
        assert!(!kept(PendingPostParts {
            outcomes: vec![ending(RecordKind::Drain, 0x50, OutcomeKind::Expired)],
            ..PendingPostParts::default()
        }));
    }

    /// The staking read is told the posts the judge holds, every input gone
    /// and no match past the end date, and no other post.
    /// Red edit: name the posts the judge calls `Open` in `held_spent_posts`.
    #[test]
    fn a_held_post_is_named_and_no_other() {
        let block = PendingPostBlock::from_parts(PendingPostParts {
            posts: vec![post(0x50, &[1]), post(0x51, &[2]), post(0x52, &[3])],
            ..PendingPostParts::default()
        });
        let judge = says(&[(0x50, Verdict::Held), (0x51, EXPIRED)]);
        let held: Vec<PCanonicalId> = block
            .held_spent_posts(&judge)
            .map(|post| post.persona)
            .collect();
        assert_eq!(held, vec![PCanonicalId::from_bytes([0x50; 32])]);
    }

    /// The outcome and its cause survive the codec, and `Debug` names no
    /// persona.
    #[test]
    fn outcomes_round_trip_and_debug_redacts_them() {
        let refused = OutcomeKind::Rejected(TerminalCause::DoubleSpend);
        let block = PendingPostBlock::from_parts(PendingPostParts {
            outcomes: vec![ending(RecordKind::Post, 0x50, refused)],
            ..PendingPostParts::default()
        });
        let endings =
            StakingOutcomes::from_postcard_bytes(&block.endings().to_postcard_bytes().unwrap())
                .unwrap();
        let back = PendingPostBlock::from_postcard_bytes(&block.to_postcard_bytes().unwrap())
            .unwrap()
            .with_endings(endings);
        assert_eq!(back, block);
        assert_eq!(back.outcomes()[0].outcome, refused);
        let shown = format!("{block:?} {:?}", block.outcomes()[0]);
        assert!(
            !shown.contains("80, 80"),
            "no persona bytes in Debug: {shown}"
        );
        assert!(shown.contains("redacted outcome"));
    }
}
