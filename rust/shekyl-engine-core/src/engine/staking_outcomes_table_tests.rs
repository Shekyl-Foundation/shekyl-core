// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One judge, one clock (Rick, 2026-12-31): what the stake lifecycle's
//! owner writes for a record and what `staking_info` reads for it, row by
//! row. A `#[path]` child of the read's tests, for their fixtures.

use super::*;
use crate::engine::stake_lifecycle::{Effect, Lifecycle, LoadFacts, SaveOutcome, Tick, WorldEvent};

#[derive(Clone, Copy, Debug)]
enum Inputs {
    Live,
    PartlySpent,
    AllSpent,
    Matched,
}

const WHO: u8 = 0x60;

/// The record of `kind`, of the persona [`WHO`], over the coins 1 and 2. A
/// post is `sent` once or signed and never sent; the other kinds are sent
/// once where they are saved ([`seal`]).
fn record_of(kind: RecordKind, sent: bool) -> Record {
    match kind {
        RecordKind::Post => Record::Post(PendingBondPost {
            state: if sent {
                PendingPostState::Dispatched {
                    at: ChainCount::from_raw(5_007),
                    attempts: 1,
                }
            } else {
                PendingPostState::Pending
            },
            ..post(WHO, &[1, 2])
        }),
        RecordKind::Claim => Record::Claim(claim(WHO, &[1, 2])),
        RecordKind::Drain => Record::Drain(drain(WHO, &[1, 2])),
        RecordKind::Release => Record::Release(PendingRelease {
            persona: persona(WHO),
            tx_bytes: vec![WHO],
            funding_gindexes: gindexes(&[1, 2]),
            state: PendingPostState::Pending,
            reference_height: REFERENCE,
            terminal: None,
        }),
    }
}

/// What the ledger holds of the record's persona: a post's is known by its
/// post alone, a claim's is bonded, and a drain's and a release's are
/// bonded and stopped.
fn facts_of(kind: RecordKind) -> LoadFacts {
    let slot = PSlot::from_raw(u32::from(WHO));
    match kind {
        RecordKind::Post => LoadFacts::default(),
        RecordKind::Claim => LoadFacts {
            bonded: [(slot, persona(WHO))].into(),
            ..LoadFacts::default()
        },
        RecordKind::Drain | RecordKind::Release => LoadFacts {
            bonded: [(slot, persona(WHO))].into(),
            stopped: [slot].into(),
            ..LoadFacts::default()
        },
    }
}

/// The records the owner leaves written after it opens over `block` with
/// `scan` at a tip of height `ledger`, every save it starts confirmed:
/// the last record it saved, or `block` when it saved none.
fn written_by_the_owner(
    block: &PendingPostBlock,
    kind: RecordKind,
    scan: &StakeScan,
    ledger: BlockHeight,
) -> PendingPostBlock {
    let snapshot = Tick {
        tip: ChainCount::with_tip(ledger).expect("the fixture's height names a chain"),
        scan: scan.clone(),
        ..Tick::default()
    };
    let (mut owner, mut effects) =
        Lifecycle::load(block.clone(), &facts_of(kind), snapshot).expect("the file loads");
    let mut written = block.clone();
    while let Some((seq, record)) = effects.iter().find_map(|e| match e {
        Effect::Save { seq, record } => Some((*seq, PendingPostBlock::clone(record))),
        _ => None,
    }) {
        written = record;
        effects = owner.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Confirmed,
        });
    }
    written
}

/// For every kind, scan frontier, wallet ledger height, and what the scan
/// shows of the record's inputs, what the owner does with the record and
/// what `staking_info` reads for it agree. A stake's post is read both
/// signed and never sent, and sent; a claim, a drain and a release are
/// saved as sent.
///
/// - the owner ends it at its end date: the read is `expired`;
/// - the owner holds it: the read is `held`;
/// - the owner removes it as landed: the read is its saved state;
/// - the owner keeps it open: the read is `confirming` with the ledger at
///   or past the end date, and its saved state before.
///
/// One thing the owner does is outside the end-date judge (`C5`): a stake
/// signed and never sent whose funding the scan no longer holds ends as
/// spent elsewhere, whatever its end date. `staking_info` has no state for
/// that: until the owner's save it shows the record as the judge reads it.
/// Those rows are counted here and their read is not compared.
///
/// Red edit: in `project`, read an open record whose end date the ledger
/// has reached as `expired` (the ledger's clock). Every row with the scan
/// behind the end date and the ledger past it fails.
#[test]
fn the_owner_and_the_read_agree_on_every_row() {
    // The kind, and whether the record was sent.
    let kinds = [
        (RecordKind::Post, false),
        (RecordKind::Post, true),
        (RecordKind::Claim, true),
        (RecordKind::Drain, true),
        (RecordKind::Release, true),
    ];
    let frontiers = [
        None,
        Some(END.to_raw() - 1),
        Some(END.to_raw()),
        Some(END.to_raw() + 50),
    ];
    let ledgers = [at(END.to_raw() - 1), END, at(END.to_raw() + 700)];
    let mut rows = 0;
    let mut wrong = Vec::new();
    let mut spent_elsewhere = 0;
    for (kind, sent) in kinds {
        for through in frontiers {
            for ledger in ledgers {
                for inputs in [
                    Inputs::Live,
                    Inputs::PartlySpent,
                    Inputs::AllSpent,
                    Inputs::Matched,
                ] {
                    let mut block = PendingPostBlock::empty();
                    seal(&mut block, record_of(kind, sent));
                    let live: BTreeSet<_> = match inputs {
                        Inputs::Live => gindexes(&[1, 2]),
                        Inputs::PartlySpent => gindexes(&[1]),
                        Inputs::AllSpent | Inputs::Matched => Vec::new(),
                    }
                    .into_iter()
                    .collect();
                    let confirmed: BTreeSet<_> = match inputs {
                        Inputs::Matched => [persona(WHO)].into(),
                        Inputs::Live | Inputs::PartlySpent | Inputs::AllSpent => BTreeSet::new(),
                    };
                    let scan = match through {
                        Some(through) => scan_of(through, &live, &confirmed),
                        None => unscanned(),
                    };
                    let row = format!(
                        "{kind:?} sent {sent} through {through:?} ledger {ledger:?} {inputs:?}"
                    );

                    let read = in_flight(&block, ledger, &scan)[0].state;
                    let saved_state = block
                        .sealed_records()
                        .next()
                        .map(|record| match record.state {
                            PendingPostState::Dispatched { .. } => InFlightState::Dispatched,
                            PendingPostState::Pending => InFlightState::Pending,
                        })
                        .expect("one record");
                    let held = block.held_spent_posts(&scan).count() == 1;
                    let written = written_by_the_owner(&block, kind, &scan, ledger);
                    let kept = written
                        .sealed_records()
                        .any(|record| record.kind == kind && *record.persona == persona(WHO));
                    let ending = written
                        .outcomes()
                        .iter()
                        .find(|ending| ending.kind == kind && ending.persona == persona(WHO))
                        .map(|ending| ending.outcome);
                    rows += 1;
                    // `C5`: an unsent post whose funding the scan covers
                    // and no longer holds, where the end date's judge does
                    // not end it: before the end date, or with every coin
                    // gone (the judge holds it).
                    let by_c5 = kind == RecordKind::Post
                        && !sent
                        && through.is_some_and(|through| {
                            matches!(inputs, Inputs::AllSpent)
                                || (matches!(inputs, Inputs::PartlySpent) && through < END.to_raw())
                        });
                    if by_c5 {
                        if ending != Some(OutcomeKind::SpentElsewhere) || kept {
                            wrong.push(format!("{row}: not ended as spent elsewhere ({ending:?})"));
                        }
                        spent_elsewhere += 1;
                        continue;
                    }
                    let (does, expected) = if ending.is_some() {
                        (
                            "ends it",
                            InFlightState::Expired {
                                funds_return_at: END,
                                cause: None,
                            },
                        )
                    } else if held {
                        ("holds it", InFlightState::Held)
                    } else if !kept {
                        ("removes it as landed", saved_state)
                    } else if ledger >= END {
                        (
                            "keeps it open past the ledger's end date",
                            InFlightState::Confirming {
                                funds_return_at: END,
                                cause: None,
                            },
                        )
                    } else {
                        ("keeps it open before the end date", saved_state)
                    };
                    if ending.is_some() && kept {
                        wrong.push(format!("{row}: an ended record is still in the file"));
                    }
                    if held && !kept {
                        wrong.push(format!("{row}: a held stake left the file"));
                    }
                    if read != expected {
                        wrong.push(format!(
                            "{row}: the owner {does} ({ending:?}), the read is {read:?}"
                        ));
                    }
                }
            }
        }
    }
    assert_eq!(rows, 5 * 4 * 3 * 4);
    assert!(
        wrong.is_empty(),
        "{} of {rows} rows disagree:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    // An unsent post, a scan that covers its funding: both coins gone at
    // three frontiers, one gone at the frontier short of the end date, each
    // at three ledger heights.
    assert_eq!(spent_elsewhere, 12, "the rows `C5` ends");
}
