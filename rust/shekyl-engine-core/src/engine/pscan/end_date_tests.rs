// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The end-date judge: its precedence table, its clock, and its evidence.

use shekyl_engine_state::pending_post_block::{
    Judge, Judged, OutcomeKind, RecordKind, TerminalCause, Verdict,
};
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot};

use super::test_scan::{scanned_nothing, scanned_through};
use super::{StakeScan, REFERENCE_MAX_AGE};

const SLOT: PSlot = PSlot::from_raw(0);
const REFERENCE: u64 = 5_000;
/// `REFERENCE + REFERENCE_MAX_AGE`: the last block that can include it.
const END: u64 = 5_100;

fn persona(byte: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([byte; 32])
}

fn gindexes(v: &[u64]) -> Vec<GlobalOutputIndex> {
    v.iter().copied().map(GlobalOutputIndex::from_raw).collect()
}

fn judge(
    scan: &StakeScan,
    kind: RecordKind,
    who: &PCanonicalId,
    reserved: &[u64],
    terminal: Option<TerminalCause>,
) -> Verdict {
    let reserved = gindexes(reserved);
    scan.judge(Judged {
        kind,
        persona: who,
        reference_height: BlockHeight::from_raw(REFERENCE),
        terminal,
        reserved: &reserved,
    })
}

/// One row of the precedence table: the record, the verdict, and why.
type Row = (
    RecordKind,
    &'static [u64],
    Option<TerminalCause>,
    Verdict,
    &'static str,
);

#[test]
fn the_fixture_end_date_is_the_reference_plus_the_age_limit() {
    assert_eq!(REFERENCE + REFERENCE_MAX_AGE.to_raw(), END);
}

/// Past the end date, the precedence table, one row a kind and cause.
#[test]
fn past_the_end_date_the_verdict_follows_the_precedence_table() {
    let scan = scanned_through(END).coins(&[1, 4, 6], SLOT).evidence();
    let who = persona(0x10);
    let ended = Verdict::Ended;
    let cases: [Row; 9] = [
        (
            RecordKind::Post,
            &[1],
            None,
            ended(OutcomeKind::Expired),
            "a stake, inputs live",
        ),
        (
            RecordKind::Post,
            &[2, 3],
            None,
            Verdict::Held,
            "a stake, every input gone, no match",
        ),
        (
            RecordKind::Post,
            &[1, 2],
            None,
            ended(OutcomeKind::SpentElsewhere),
            "a stake, one input gone",
        ),
        (
            RecordKind::Post,
            &[],
            None,
            ended(OutcomeKind::Expired),
            "a stake that reserved nothing",
        ),
        (
            RecordKind::Post,
            &[],
            Some(TerminalCause::FeeTooLow),
            ended(OutcomeKind::Rejected(TerminalCause::FeeTooLow)),
            "a stake that reserved nothing, refused",
        ),
        (
            RecordKind::Claim,
            &[],
            Some(TerminalCause::Malformed),
            ended(OutcomeKind::EndedUnconfirmed(Some(
                TerminalCause::Malformed,
            ))),
            "a zero-fee claim, refused: the scan cannot see whether it landed",
        ),
        (
            RecordKind::Drain,
            &[4],
            Some(TerminalCause::FeeTooLow),
            ended(OutcomeKind::Rejected(TerminalCause::FeeTooLow)),
            "a drain, refused",
        ),
        (
            RecordKind::Release,
            &[5, 6],
            None,
            ended(OutcomeKind::SpentElsewhere),
            "an exit, one input gone",
        ),
        (
            RecordKind::Drain,
            &[8, 9],
            None,
            Verdict::Landed,
            "a drain, every input gone",
        ),
    ];
    for (kind, reserved, terminal, want, why) in cases {
        assert_eq!(judge(&scan, kind, &who, reserved, terminal), want, "{why}");
    }
}

/// The clock is the scan's frontier, inclusive against an inclusive end
/// date: one block short, nothing ends; at the end date, it does.
/// Red edit: compare the frontier with `>` in `StakeScan::covers`.
#[test]
fn a_record_ends_when_the_scan_covers_its_end_date_and_not_a_block_before() {
    let who = persona(0x11);
    for kind in [
        RecordKind::Post,
        RecordKind::Claim,
        RecordKind::Drain,
        RecordKind::Release,
    ] {
        let short = scanned_through(END - 1).coins(&[7], SLOT).evidence();
        assert_eq!(
            judge(&short, kind, &who, &[7], None),
            Verdict::Open,
            "{kind:?}"
        );
        let at = scanned_through(END).coins(&[7], SLOT).evidence();
        assert_eq!(
            judge(&at, kind, &who, &[7], None),
            Verdict::Ended(OutcomeKind::Expired),
            "{kind:?}"
        );
    }
    let spent = |through| scanned_through(through).evidence();
    assert_eq!(
        judge(&spent(END - 1), RecordKind::Post, &who, &[7], None),
        Verdict::Open,
        "a fully spent stake is held only once the scan covers its end date"
    );
    assert_eq!(
        judge(&spent(END), RecordKind::Post, &who, &[7], None),
        Verdict::Held
    );
}

/// Landing does not wait for the end date: a matched stake, and a claim,
/// drain, or exit whose every input is spent, is landed as soon as the
/// scan shows it.
#[test]
fn a_record_lands_as_soon_as_the_scan_shows_it() {
    let who = persona(0x12);
    let early = scanned_through(REFERENCE + 1).confirmed(who).evidence();
    assert_eq!(
        judge(&early, RecordKind::Post, &who, &[7], None),
        Verdict::Landed
    );
    assert_eq!(
        judge(&early, RecordKind::Post, &persona(0x13), &[7], None),
        Verdict::Open,
        "another persona's match lands nothing"
    );
    for kind in [RecordKind::Claim, RecordKind::Drain, RecordKind::Release] {
        assert_eq!(
            judge(&early, kind, &who, &[7], None),
            Verdict::Landed,
            "{kind:?}"
        );
    }
    let late = scanned_through(END + 50).confirmed(who).evidence();
    assert_eq!(
        judge(&late, RecordKind::Post, &who, &[], None),
        Verdict::Landed,
        "a matched stake is landed, not held or ended, past its end date"
    );
}

/// No saved scan, and a saved scan that has verified nothing, are no
/// evidence: every record is open, past any end date, whatever it
/// reserved.
#[test]
fn without_evidence_every_record_is_open() {
    let who = persona(0x14);
    for scan in [StakeScan::from_saved(None), scanned_nothing().evidence()] {
        assert_eq!(scan.frontier(), None);
        for kind in [
            RecordKind::Post,
            RecordKind::Claim,
            RecordKind::Drain,
            RecordKind::Release,
        ] {
            assert_eq!(
                judge(&scan, kind, &who, &[7], None),
                Verdict::Open,
                "{kind:?}"
            );
            assert_eq!(
                judge(&scan, kind, &who, &[], None),
                Verdict::Open,
                "{kind:?}"
            );
        }
    }
}

/// The saved frontier is exclusive and the evidence's inclusive: one
/// conversion, in the constructor.
#[test]
fn the_evidence_frontier_is_the_last_block_the_saved_scan_verified() {
    let saved = scanned_through(10_926);
    assert_eq!(saved.state().synced_height(), BlockHeight::from_raw(10_927));
    assert_eq!(
        saved.evidence().frontier(),
        Some(BlockHeight::from_raw(10_926))
    );
    assert!(saved.evidence().covers(BlockHeight::from_raw(10_926)));
    assert!(!saved.evidence().covers(BlockHeight::from_raw(10_927)));
}
