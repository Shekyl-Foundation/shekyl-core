// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! View-bound emission verdicts over planted claim rows. The ingest scenario
//! independently exercises both proof authentication and the settlement writer.

use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::fault::{Corrupt, SettlementCheck, ViewRead};
use crate::harness::fixture::{
    anchored_on, balanced_emission, chain_of, emission_vin, listed_on, point, spendable_chain,
};
use crate::harness::{assert_refused, defined, MockChain};
use crate::rule_set::{CappedEpoch, RuleSet, SettlementEpochBlocks};
use crate::rules::tx_against::{ReferenceContext, I15};
use crate::rules::tx_emission::J19;
use crate::rules::tx_emission_against::judge_emission_claim;
use crate::rules::TxContext;
use crate::verdict::{Locus, TxSlot};
use shekyl_archival_retention::EpochViewError;
use shekyl_types::archival::{
    BondRecord, HeldShard, Holdings, RMarket, ServedCount, SettlementRow, SigmaWorkMilli,
    COUNTED_DRAWS, SERVE_THRESHOLD_PASSES,
};
use shekyl_types::{
    BlockCount, BlockHeight, CurveTreeRoot, ExitOutputsHash, PCanonicalId, SettlementEpoch, ShardId,
};
use shekyl_units::AtomicUnits;
use shekyl_wire::{Ct, Input, Transaction};

const KI: [u8; 32] = point(9);
const CLAIMED: u64 = 0;

/// A fee-bearing emission claiming `CLAIMED`, with the harness's parseable
/// vin, unanchored.
fn emission() -> Transaction {
    let Input::ArchivalRewardEmission { canonical_bytes } = emission_vin(0x23, &[CLAIMED]) else {
        unreachable!("emission_vin builds an emission input");
    };
    balanced_emission(KI, canonical_bytes, 5)
}

/// A reference context as J21 would yield it on an empty tree — enough
/// for the sequence to be asked; nothing here verifies against it.
const REFERENCE: ReferenceContext = ReferenceContext {
    ref_height: BlockHeight::ZERO,
    anchor: CurveTreeRoot::EMPTY,
    tree_depth: 0,
};

/// A short epoch, so a mock chain of a few dozen blocks has closed one:
/// twenty blocks, a cap of five inside it.
fn short_epochs() -> RuleSet {
    RuleSet::GENESIS.with_levers(
        None,
        CappedEpoch::new(
            SettlementEpochBlocks::new(20).expect("non-zero"),
            BlockCount::from_raw(5),
        )
        .expect("a valid pair"),
    )
}

/// Off the `Emission` class the sequence judges nothing and records its
/// two rows vacuous — the row-was-evaluated recording `run_tx` makes. J26
/// is `form`'s since 2026-10-16 (`judge_proofs`), recorded there.
#[test]
fn off_the_emission_class_the_rows_are_recorded_vacuous() {
    let chain = spendable_chain();
    let spend = listed_on(&chain, KI);
    chain.with_view(|view| {
        let mut coverage = RuleCoverage::EMPTY;
        let cx = TxContext::derive(&spend, TxSlot::Lone, &mut coverage)
            .expect("a spend classifies")
            .on_network(crate::HARNESS_NETWORK);
        defined(judge_emission_claim(
            &cx,
            &view,
            &RuleSet::GENESIS,
            None,
            None,
            &mut coverage,
        ))
        .expect("a spend is not judged here");
        assert!(coverage.contains(CenRow::J23));
        assert!(coverage.contains(CenRow::J25));
        assert!(
            !coverage.contains(CenRow::J26),
            "J26 is not this sequence's"
        );
    });
}

/// J26's body, I15's verify over the claim's spend subset, asked directly
/// — the harness's filler proof over
/// one spend is refused; a subset of no spends is admitted exactly when the
/// proof is absent (the shared body's arm: H22 refuses a claim with no
/// spends first, SL-D13); a slot that names no `ToKey` is refused.
#[test]
fn i15_over_the_spend_subset_refuses_filler_and_requires_absence_over_nothing() {
    let tx = emission();
    assert!(
        I15::verify(&tx, &[0], &REFERENCE, &crate::HARNESS_NETWORK_ID).is_err(),
        "filler proof"
    );
    assert!(
        I15::verify(&tx, &[], &REFERENCE, &crate::HARNESS_NETWORK_ID).is_err(),
        "a proof over no spends"
    );
    assert!(
        I15::verify(&tx, &[1], &REFERENCE, &crate::HARNESS_NETWORK_ID).is_err(),
        "the emission slot is not a spend"
    );
    let mut absent = tx;
    if let Ct::Fcmp {
        prunable: Some(p), ..
    } = &mut absent.ct
    {
        p.fcmp_proof.clear();
    }
    assert!(
        I15::verify(&absent, &[], &REFERENCE, &crate::HARNESS_NETWORK_ID).is_ok(),
        "nothing to prove"
    );
    assert!(
        I15::verify(&absent, &[0], &REFERENCE, &crate::HARNESS_NETWORK_ID).is_err(),
        "a spend with no proof"
    );
}

/// An unfinalized claim fails before authentication or epoch reads.
#[test]
fn window_precedes_reference_and_epoch_reads() {
    let never_closed = spendable_chain();
    let closed_not_settled = spendable_chain().with_close(
        SettlementEpoch::from_raw(CLAIMED),
        AtomicUnits::from_raw(1_000_000),
    );
    for chain in [never_closed, closed_not_settled] {
        refuses_before_epoch_reads(&chain);
    }
}

fn refuses_before_epoch_reads(chain: &MockChain) {
    let tx = anchored_on(chain, emission());
    chain.with_view(|view| {
        for reference in [Some(&REFERENCE), None] {
            let mut coverage = RuleCoverage::EMPTY;
            let cx = TxContext::derive(&tx, TxSlot::Lone, &mut coverage)
                .expect("an emission classifies")
                .on_network(crate::HARNESS_NETWORK);
            assert_refused(
                defined(judge_emission_claim(
                    &cx,
                    &view,
                    &RuleSet::GENESIS,
                    reference,
                    None,
                    &mut coverage,
                )),
                CenRow::J25,
                Locus::Tx { slot: TxSlot::Lone },
            );
            assert!(!coverage.contains(CenRow::J23));
            assert!(!coverage.contains(CenRow::J25));
        }
    });
}

/// The sequence attributes an unreadable vin to its canonical parse rule.
#[test]
fn j19_refuses_an_unreadable_vin_when_asked_alone() {
    let chain = spendable_chain();
    let tx = anchored_on(&chain, balanced_emission(KI, vec![0xff; 8], 5));
    chain.with_view(|view| {
        let mut coverage = RuleCoverage::EMPTY;
        let cx = TxContext::derive(&tx, TxSlot::Lone, &mut coverage)
            .expect("an emission classifies by its input kind")
            .on_network(crate::HARNESS_NETWORK);
        assert_refused(
            defined(judge_emission_claim(
                &cx,
                &view,
                &RuleSet::GENESIS,
                Some(&REFERENCE),
                None,
                &mut coverage,
            )),
            CenRow::J19,
            Locus::Tx { slot: TxSlot::Lone },
        );
    });
}

/// Even with settled rows present, a missing reference or invalid Auth-P
/// is refused before J23 reads the persona's record.
#[test]
fn j25_refuses_a_claim_the_verify_rejects_and_one_with_no_reference() {
    let rules = short_epochs();
    let epoch = SettlementEpoch::from_raw(CLAIMED);
    let close_height = rules
        .settlement_schedule()
        .close_height(CLAIMED)
        .expect("epoch 0 closes");
    // Past the epoch's slash pass so the historically closed prefix is recorded.
    let settled_at = rules.settlement_schedule().slash_deadline_height(CLAIMED);
    assert!(
        close_height <= settled_at,
        "an epoch settles after it closes"
    );
    let chain = chain_of(settled_at + 6)
        .with_close(epoch, AtomicUnits::from_raw(1_000_000))
        .with_gather(epoch, SigmaWorkMilli::from_raw(1_000));
    let tx = anchored_on(&chain, emission());
    chain.with_view(|view| {
        for reference in [Some(&REFERENCE), None] {
            let mut coverage = RuleCoverage::EMPTY;
            let cx = TxContext::derive(&tx, TxSlot::Lone, &mut coverage)
                .expect("an emission classifies")
                .on_network(crate::HARNESS_NETWORK);
            assert_refused(
                defined(judge_emission_claim(
                    &cx,
                    &view,
                    &rules,
                    reference,
                    None,
                    &mut coverage,
                )),
                CenRow::J25,
                Locus::Tx { slot: TxSlot::Lone },
            );
            assert!(!coverage.contains(CenRow::J23), "no authenticated persona");
            assert!(!coverage.contains(CenRow::J25));
        }
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemberCase {
    Admitted,
    WrongClaimCount,
    WrongStoredCount,
    Nonmember,
    NotServed,
    MissingMarket,
    ZeroMarket,
    WorkAboveTotal,
    MissingBudget,
    MemberWithoutTotal,
}

const MEMBER_BUDGET: AtomicUnits = AtomicUnits::from_raw(1_000_000);
// The fixture has one open shard with one market co-holder. Its age is zero.
const MEMBER_WORK: u64 = shekyl_archival_retention::WORK_MILLI_SCALE;
const MEMBER_MICRO: u64 = shekyl_archival_retention::WORK_MICRO_SCALE;

fn member_record(
    keys: crate::harness::fixture::FixturePersona,
    shard: ShardId,
    epoch: SettlementEpoch,
) -> BondRecord {
    BondRecord {
        hybrid_pubkey: keys.identity,
        bond_spend_pk: keys.bond_spend,
        receipt_sign_pk: keys.receipt,
        endpoint: [0xe0; 32],
        exit_outputs: ExitOutputsHash::from_bytes([0; 32]),
        join_settlement_epoch: epoch,
        bonded_total: AtomicUnits::from_raw(
            shekyl_archival_retention::archival_params().bond_floor_atomic,
        ),
        holdings: Holdings::shard_set(vec![HeldShard {
            shard,
            add_epoch: epoch,
        }])
        .expect("one holding"),
        bad_intervals: vec![],
        claimed_settlement_epochs: vec![],
        first_paying_emission_height: None,
    }
}

impl MemberCase {
    fn plant(
        self,
        mut chain: MockChain,
        persona: PCanonicalId,
        epoch: SettlementEpoch,
        shard: ShardId,
    ) -> MockChain {
        let count = if self == Self::WrongStoredCount { 2 } else { 1 };
        let passes = if self == Self::NotServed {
            0
        } else {
            SERVE_THRESHOLD_PASSES
        };
        if self != Self::Nonmember {
            chain = chain
                .with_market_member(persona, epoch, ServedCount::new(count).unwrap())
                .with_settlement_row(
                    persona,
                    epoch,
                    shard,
                    SettlementRow::settle(passes, COUNTED_DRAWS).unwrap(),
                );
        }
        if self != Self::MissingBudget {
            chain = chain.with_close(epoch, MEMBER_BUDGET);
        }
        if self != Self::MemberWithoutTotal {
            let total = if self == Self::WorkAboveTotal {
                MEMBER_WORK - 1
            } else {
                MEMBER_WORK
            };
            chain = chain.with_gather(epoch, SigmaWorkMilli::from_raw(total));
        }
        match self {
            Self::MissingMarket => chain,
            Self::ZeroMarket => chain.with_r_market(shard, epoch, RMarket::from_raw(0)),
            _ => chain.with_r_market(shard, epoch, RMarket::from_raw(1)),
        }
    }
}

/// Exercise the actual consensus judge with a chain-independent proof key. The
/// same store rows feed the wallet reader. A malformed claim is a J23 refusal,
/// while an inconsistent stored member view identifies the failed SI-25 check.
#[test]
fn member_rows_drive_the_claim_judge_and_wallet_reader() {
    let rules = short_epochs();
    let epoch = SettlementEpoch::from_raw(CLAIMED);
    let height =
        BlockHeight::from_raw(rules.settlement_schedule().slash_deadline_height(CLAIMED) + 1);
    let Input::ArchivalRewardEmission { canonical_bytes } = emission_vin(0x23, &[CLAIMED]) else {
        unreachable!("an emission input");
    };
    let mut vin = J19::parse(&canonical_bytes).unwrap();
    let keys = crate::harness::fixture::persona([0x23; 32]);
    let persona = keys.id;
    let entry = &mut vin.work_claim[0].shard_entries[0];
    entry.scarcity_micro = u32::try_from(MEMBER_MICRO).unwrap();
    let shard = ShardId::from_raw(entry.shard_id);
    vin.reward_amount_plain[0] = MEMBER_BUDGET.to_raw();
    let chain =
        chain_of(height.to_raw()).with_bond_record(persona, member_record(keys, shard, epoch));
    let claim_tx = |vin: &shekyl_archival_retention::ArchivalRewardEmissionVin| {
        anchored_on(
            &chain,
            balanced_emission(KI, vin.serialize().unwrap(), MEMBER_BUDGET.to_raw()),
        )
    };
    let tx = claim_tx(&vin);
    // A second distinct wire entry is count-invalid before any settlement read.
    let mut extra = vin.work_claim[0].shard_entries[0].clone();
    extra.shard_id += 1;
    vin.work_claim[0].shard_entries.push(extra);
    let padded = claim_tx(&vin);
    let expected_entry = &vin.work_claim[0].shard_entries[..1];
    for case in [
        MemberCase::Admitted,
        MemberCase::WrongClaimCount,
        MemberCase::WrongStoredCount,
        MemberCase::Nonmember,
        MemberCase::NotServed,
        MemberCase::MissingMarket,
        MemberCase::ZeroMarket,
        MemberCase::WorkAboveTotal,
        MemberCase::MissingBudget,
        MemberCase::MemberWithoutTotal,
    ] {
        let chain = case.plant(chain.clone(), persona, epoch, shard);
        let tx = if case == MemberCase::WrongClaimCount {
            &padded
        } else {
            &tx
        };
        chain.with_view(|view| {
            let mut coverage = RuleCoverage::EMPTY;
            let cx = TxContext::derive(tx, TxSlot::Lone, &mut coverage)
                .unwrap()
                .on_network(crate::HARNESS_NETWORK);
            // This descendant of the judge module can use its private constructor.
            let kept = super::EmissionProofs::minted(&cx, &rules, &REFERENCE);
            let verdict = judge_emission_claim(
                &cx,
                &view,
                &rules,
                Some(&REFERENCE),
                Some(&kept),
                &mut coverage,
            );
            let floor = crate::EpochFloor::under(height, rules.settlement_schedule());
            let wallet = crate::archival::member_epoch_view(&view, &rules, &persona, epoch, floor);
            let corruption =
                |check| ViewRead::Corrupt(Corrupt::SettlementIntegrity { epoch, check });
            let assert_both_fault = |check| {
                let fault = corruption(check);
                assert_eq!(verdict.as_ref().unwrap_err(), &fault, "{case:?}");
                assert_eq!(wallet.as_ref().unwrap_err(), &fault, "{case:?}");
            };
            match case {
                MemberCase::Admitted => {
                    assert_eq!(verdict, Ok(Ok(Some(super::ClaimProofs::Kept(kept)))));
                    assert!(coverage.contains(CenRow::J23) && coverage.contains(CenRow::J25));
                    assert_eq!(wallet.unwrap().unwrap().terms().entries(), expected_entry);
                }
                MemberCase::WrongClaimCount
                | MemberCase::WrongStoredCount
                | MemberCase::NotServed => {
                    assert_refused(
                        defined(verdict),
                        CenRow::J23,
                        Locus::Tx { slot: TxSlot::Lone },
                    );
                    if case == MemberCase::WrongClaimCount {
                        assert_eq!(wallet.unwrap().unwrap().terms().entries(), expected_entry);
                    } else {
                        let (count, actual) = if case == MemberCase::NotServed {
                            (1, 0)
                        } else {
                            (2, 1)
                        };
                        assert_eq!(
                            wallet.unwrap_err(),
                            corruption(SettlementCheck::MemberCountMismatch {
                                persona,
                                expected: ServedCount::new(count).unwrap(),
                                actual
                            })
                        );
                    }
                }
                MemberCase::Nonmember => {
                    assert_refused(
                        defined(verdict),
                        CenRow::J23,
                        Locus::Tx { slot: TxSlot::Lone },
                    );
                    assert_eq!(wallet.unwrap(), None);
                }
                MemberCase::WorkAboveTotal => {
                    let fault = verdict.unwrap_err();
                    assert_eq!(wallet.unwrap_err(), fault);
                    let ViewRead::Corrupt(Corrupt::SettlementIntegrity {
                        epoch: observed_epoch,
                        check:
                            SettlementCheck::InvalidMemberView {
                                persona: observed_persona,
                                cause: EpochViewError::WorkAboveTotal { work, total },
                            },
                    }) = fault
                    else {
                        panic!("unexpected total fault {fault:?}")
                    };
                    assert_eq!((observed_epoch, observed_persona), (epoch, persona));
                    assert_eq!(
                        (work.to_raw(), total.to_raw()),
                        (MEMBER_WORK, MEMBER_WORK - 1)
                    );
                }
                MemberCase::MissingMarket | MemberCase::ZeroMarket => {
                    let observed = (case == MemberCase::ZeroMarket).then_some(RMarket::from_raw(0));
                    assert_both_fault(SettlementCheck::MemberMarketInvalid { shard, observed });
                }
                MemberCase::MissingBudget => {
                    assert_both_fault(SettlementCheck::SettledWithoutBudget)
                }
                MemberCase::MemberWithoutTotal => {
                    assert_both_fault(SettlementCheck::MemberEpochUnsettled { persona })
                }
            }
        });
    }
}
