// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One slash chain, judged in phases (`CHAIN_RULES_SLICE_8.md` §5 rows 2,
//! 3 and 5), on admitted bundles.
//!
//! The chain runs the settled schedule (`scenario_shard::settled_rules`):
//! admitted draws give a pair its counted draws only there. One persona
//! joins two shards, serves one of them, and is slashed on the shard it
//! never served. Every drawing block's bundle is filed and admitted by the
//! next block (`admitted_draws::serve_to`); the persona passes its draws on
//! the served shard and withholds those on the other, so the admitted
//! bundles file those as misses. The phases then run on that record, in
//! order, without re-mining the chain:
//!
//! - The chain is the forged shard-fill chain through shard 1's close
//!   (`forged_fill`, `CHAIN_FORGE.md` `CF-4a`): real spends, proved once,
//!   every rule judging them as they connect. A compact join names only shards that
//!   are closed, final and priced at its parent (CEN-J15). One block before
//!   both operands lift, the join is refused on J15; at the first
//!   admissible height it connects.
//! - The failure window: epochs of draws on both pairs, the served one
//!   passed and the other withheld, then the slash in the deadline block
//!   of the unserved pair's eleventh miss. An epoch that leaves the pair
//!   short of its counted draws is not an observation and adds no miss,
//!   so the slash's epoch is read off the settlement rows.
//! - The driver's Reinstate connects, and the wallet-side
//!   `verify_reinstate_bond_post` agrees with the fold on the same vin.
//! - J18 refuses a second Reinstate and one whose holdings changed. J16
//!   refuses a Release inside the cooldown, then accepts one at the
//!   cooldown's boundary over the served anchor: the last epoch in which a
//!   draw on the kept shard passed.
//!
//! Live lane: the fill is some five hundred real proofs
//! (`cargo test -p shekyl-chain-ingest --features pipeline -- --ignored
//! the_slash_chain`).

use shekyl_archival_retention::persona_shape::PERSONA_SPENDS;
use shekyl_archival_retention::{
    last_passes_recorded, last_passes_recorded_from, verify_reinstate_bond_post, HoldingsKind,
    ARCHIVAL_BOND_FLOOR_ATOMIC, FAILURE_WINDOW_M, FAILURE_WINDOW_N, RELEASE_COOLDOWN_EPOCHS,
};
use shekyl_bundle_producer::DrawTarget;
use shekyl_chain_rules::{CenRow, EpochFloor, RecordWriteKind, SettlementSchedule};
use shekyl_types::archival::{BadInterval, BondRecord, HeldShard, Holdings, SettlementOutcome};
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch, ShardId};
use shekyl_units::AtomicUnits;

use crate::admitted_draws::{bundle_for, serve_to, DriverWitness};
use crate::archival_driver::{at_post, at_release, record_of, refused_at, ENDPOINT, FEE};
use crate::chain_drive::{failure_window_epochs, Driven};
use crate::connector::{BundleOffered, OfferBundle};
use crate::forged_fill::{self, FIRST_POST_COINBASE};
use crate::scenario::{FreeHash, Mined, Scenario};
use crate::scenario_archival::{shard_set, Persona};
use crate::scenario_shard::{
    first_admissible_compact_join, first_pricing_epoch, settled_epoch, settled_schedule, Filled,
};
use crate::schedule::ChainRules;
use shekyl_harness_spender::Spender;
use shekyl_network::Network;

/// The two coinbases each release rides: a refused one never connects, so the
/// next spends them again.
const RELEASE_COINBASES: [BlockHeight; PERSONA_SPENDS] = [
    BlockHeight::from_raw(FIRST_POST_COINBASE + 2),
    BlockHeight::from_raw(FIRST_POST_COINBASE + 3),
];

/// The join this chain is about: two shards, one of them never served.
struct Joined {
    persona: Persona,
    served: u64,
    unserved: u64,
    join_epoch: u64,
}

/// The record after the slash, before the reinstate.
struct Slashed {
    record: BondRecord,
    slash_epoch: u64,
}

/// The record after the reinstate closed the interval.
struct Reinstated {
    stored: BondRecord,
    reinstate_epoch: u64,
}

/// The chain the phases share. Each phase mines forward; none rebuilds it.
struct SlashChain {
    rules: ChainRules,
    schedule: SettlementSchedule,
    drive: Driven,
    /// The two shards the fill closed, ascending.
    filled: Filled,
    /// The witness every served block commits to.
    witness: DriverWitness,
}

impl SlashChain {
    /// The height of the next block.
    fn height(&self) -> BlockHeight {
        self.drive.height()
    }

    /// The forged shard-fill chain through shard 1's close. It loads
    /// straight: round-tripping, when the caller asks for it, starts after
    /// this returns.
    async fn open(name: &str) -> Self {
        let schedule = settled_schedule();
        let (scenario, chain, rules, filled) = forged_fill::connect(name, settled_epoch(), 2).await;
        let drive = Driven::begin(scenario, chain);
        assert_eq!(
            filled
                .closed
                .iter()
                .map(|c| c.shard.to_raw())
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        Self {
            rules,
            schedule,
            drive,
            filled,
            witness: DriverWitness::new(0x64),
        }
    }

    /// Serve every block up to `until`: `join`'s persona passes each draw
    /// on its served shard while `passes_through` (an epoch) allows, and
    /// withholds every other draw.
    async fn serve(&mut self, join: &Joined, passes_through: u64, until: BlockHeight) {
        let served = ShardId::from_raw(join.served);
        let schedule = self.schedule;
        let passes = move |h: BlockHeight, target: &DrawTarget| {
            target.shard == served && schedule.epoch_at_height(h.to_raw()) <= passes_through
        };
        let signers: [&shekyl_harness_spender::Persona; 1] = [&join.persona];
        serve_to(&mut self.drive, &self.witness, &signers, &passes, until).await;
    }

    /// Serve every block up to `until`: `join`'s persona passes each draw
    /// on either shard it holds while `passes_through` (an epoch) allows,
    /// and withholds every draw after it.
    async fn serve_held(&mut self, join: &Joined, passes_through: u64, until: BlockHeight) {
        let held = [
            ShardId::from_raw(join.served),
            ShardId::from_raw(join.unserved),
        ];
        let schedule = self.schedule;
        let passes = move |h: BlockHeight, target: &DrawTarget| {
            held.contains(&target.shard) && schedule.epoch_at_height(h.to_raw()) <= passes_through
        };
        let signers: [&shekyl_harness_spender::Persona; 1] = [&join.persona];
        serve_to(&mut self.drive, &self.witness, &signers, &passes, until).await;
    }

    /// [`Self::serve`] up to `until`, every draw on the served shard a
    /// pass, except through the epoch `rest`: its blocks are mined with no
    /// bundle filed.
    async fn serve_resting(&mut self, join: &Joined, until: BlockHeight, rest: Option<u64>) {
        let epoch_blocks = self.schedule.blocks().get();
        let rested = rest.map(|epoch| {
            (
                BlockHeight::from_raw(epoch * epoch_blocks),
                BlockHeight::from_raw((epoch + 1) * epoch_blocks),
            )
        });
        loop {
            let h = self.height();
            if h >= until {
                return;
            }
            match rested {
                Some((from, to)) if h >= from && h < to => {
                    self.drive.advance_to(until.min(to)).await;
                }
                Some((from, _)) if h < from && from < until => {
                    self.serve(join, u64::MAX, from).await;
                }
                _ => {
                    self.serve(join, u64::MAX, until).await;
                    return;
                }
            }
        }
    }

    /// The join onto shards 0 and 1 — one block early, refused on J15; at
    /// the first admissible height, connected (§5 row 6).
    async fn join_two_shards(&mut self) -> Joined {
        let persona = Persona::on(Network::Regtest, 11);
        let served = 1u64;
        let unserved = 0u64;
        let admissible = self
            .filled
            .closed
            .iter()
            .map(|&close| first_admissible_compact_join(&self.rules, close))
            .max()
            .expect("two shards closed");
        let early = admissible - BlockCount::ONE;
        self.drive.advance_to(early).await;
        assert_eq!(self.height(), early);
        let riding = |chain: &[Mined], scenario: &Scenario<FreeHash>, height: BlockHeight| {
            Spender::on(scenario.network_id(), chain).spend_coinbase_posting(
                scenario.wallet(),
                BlockHeight::from_raw(FIRST_POST_COINBASE),
                height,
                FEE,
                Some(&persona.join(
                    shard_set(vec![unserved, served]),
                    ENDPOINT,
                    &scenario.network_id(),
                )),
            )
        };
        let one_early = riding(&self.drive.chain, &self.drive.scenario, early);
        refused_at(
            self.drive.connect(vec![one_early]).await,
            CenRow::J15,
            at_post(0),
        );
        self.drive.advance_to(admissible).await;
        // The price the join reads: the slash pass that first finds the
        // later shard final gathers an `r_market` row for both, and that
        // epoch is the watermark at the join's parent.
        let priced_epoch = self
            .filled
            .closed
            .iter()
            .map(|&close| first_pricing_epoch(&self.rules, close))
            .max()
            .expect("two shards closed");
        let pass = self.schedule.slash_deadline_height(priced_epoch);
        assert_eq!(admissible.to_raw(), pass + 1, "the join follows that pass");
        let pricing = &self.drive.chain[usize::try_from(pass).expect("small")];
        let gather = pricing
            .archival
            .gathers()
            .iter()
            .find(|g| g.epoch().to_raw() == priced_epoch)
            .expect("the pass gathers the epoch it settles");
        for shard in [unserved, served] {
            assert!(
                gather.r_market().iter().any(|(id, _)| id.to_raw() == shard),
                "epoch {priced_epoch}'s gather priced shard {shard}"
            );
        }
        let join_height = self.height();
        let join_epoch = self.schedule.epoch_at_height(join_height.to_raw());
        let joining = riding(&self.drive.chain, &self.drive.scenario, join_height);
        let block = self
            .drive
            .connect(vec![joining])
            .await
            .unwrap_or_else(|outcome| panic!("the join connects at {join_height}: {outcome}"));
        assert!(
            block.judged_by.contains(&CenRow::J15),
            "J15 judged the join"
        );
        assert_eq!(block.archival.records()[0].kind(), RecordWriteKind::Insert);
        Joined {
            persona,
            served,
            unserved,
            join_epoch,
        }
    }

    /// The failure window on admitted bundles: draws on both pairs in every
    /// epoch from `E_join + 1`, passed on the served shard and withheld on
    /// the other, then the slash in the deadline block of the unserved
    /// pair's `m`-th miss.
    ///
    /// **Which epoch that is, is read off the chain.** A draw is selected
    /// from the seed and the block's hash, and a full pair is selected one
    /// time in sixteen (`select_draw`), so an epoch can leave a pair short
    /// of its counted draws and settle it `NonObservation`. That is not an
    /// observation: it adds no miss and no pass (`failure_window`). The
    /// slash therefore lands at the pass of the `m`-th `Missed` row,
    /// `E_join + m` only when no epoch before it came up short. The pass of
    /// every epoch is read as it lands: no slash before the `m`-th miss,
    /// and the slash in that pass's block.
    ///
    /// `rest`, when given, is an epoch in which no block is served: every
    /// block of it is mined without a filed bundle, so neither pair is
    /// issued its counted draws there and the epoch is no observation.
    /// That forces the late slash a short epoch causes by chance.
    async fn slash_the_unserved_shard(&mut self, join: &Joined, rest: Option<u64>) -> Slashed {
        let misses_to_slash = failure_window_epochs();
        let mut misses = 0u64;
        let mut outcomes: Vec<(u64, Option<SettlementOutcome>)> = Vec::new();
        let mut epoch = join.join_epoch;
        let (slash_epoch, deadline) = loop {
            epoch += 1;
            assert!(
                epoch <= join.join_epoch + 3 * misses_to_slash,
                "no slash in three failure windows; the unserved pair settled {outcomes:?}"
            );
            let deadline = self.schedule.slash_deadline_height(epoch);
            self.serve_resting(join, BlockHeight::from_raw(deadline + 1), rest)
                .await;
            let pass = &self.drive.chain[usize::try_from(deadline).expect("small")].archival;
            let outcome = pass
                .settlements()
                .iter()
                .find(|s| s.epoch.to_raw() == epoch && s.shard.to_raw() == join.unserved)
                .map(|s| s.row.outcome());
            assert_ne!(
                outcome,
                Some(SettlementOutcome::Served),
                "no draw on the unserved shard is passed"
            );
            let missed = outcome == Some(SettlementOutcome::Missed);
            if rest == Some(epoch) {
                assert!(!missed, "a rested epoch is no observation: {outcome:?}");
            }
            outcomes.push((epoch, outcome));
            misses += u64::from(missed);
            let slashed = !pass.slashes().is_empty();
            assert_eq!(
                slashed,
                missed && misses == misses_to_slash,
                "epoch {epoch}: the slash is the pass of miss {misses_to_slash}; settled {outcomes:?}"
            );
            if slashed {
                break (epoch, deadline);
            }
        };
        let slashed_at: Vec<u64> = self
            .drive
            .chain
            .iter()
            .filter(|b| !b.archival.slashes().is_empty())
            .map(|b| b.height.to_raw())
            .collect();
        assert_eq!(slashed_at, vec![deadline], "one slash on the chain");
        // The rows the deadline block settled, ahead of the slash it
        // decided on them: the unserved shard Missed; the served one Served,
        // or short of its counted draws.
        let pass = &self.drive.chain[usize::try_from(deadline).expect("small")].archival;
        let settled: Vec<(u64, SettlementOutcome)> = pass
            .settlements()
            .iter()
            .map(|s| {
                assert_eq!(s.persona, join.persona.id());
                assert_eq!(s.epoch.to_raw(), slash_epoch);
                (s.shard.to_raw(), s.row.outcome())
            })
            .collect();
        let mut shards = vec![join.served, join.unserved];
        shards.sort_unstable();
        assert_eq!(
            settled.iter().map(|(shard, _)| *shard).collect::<Vec<_>>(),
            shards,
            "one row per pair, in shard order"
        );
        for (shard, outcome) in &settled {
            if *shard == join.unserved {
                assert_eq!(*outcome, SettlementOutcome::Missed);
            } else {
                assert_ne!(
                    *outcome,
                    SettlementOutcome::Missed,
                    "every served draw passed"
                );
            }
        }
        let slash = &pass.slashes()[0];
        assert_eq!(slash.entry.persona, join.persona.id());
        assert_eq!(slash.entry.shard.to_raw(), join.unserved);
        assert_eq!(slash.entry.epoch.to_raw(), slash_epoch);
        assert_eq!(slash.burned.to_raw(), ARCHIVAL_BOND_FLOOR_ATOMIC);

        let record = record_of(&self.drive.scenario, &join.persona).await;
        assert_eq!(record.bonded_total.to_raw(), ARCHIVAL_BOND_FLOOR_ATOMIC);
        let Holdings::ShardSet(held) = &record.holdings else {
            panic!("compact");
        };
        assert_eq!(
            held.iter().map(|h| h.shard.to_raw()).collect::<Vec<_>>(),
            vec![join.served]
        );
        assert_eq!(
            record.bad_intervals,
            vec![BadInterval {
                start_epoch: slash_epoch,
                end_exclusive: BadInterval::OPEN_END,
            }]
        );
        Slashed {
            record,
            slash_epoch,
        }
    }

    /// The Reinstate connects. The wallet-side verify and the fold read the
    /// same vin, and the store holds the post-image.
    async fn reinstate_and_match_the_wallet_verify(
        &mut self,
        join: &Joined,
        slashed: &Slashed,
    ) -> Reinstated {
        let vin = join.persona.reinstate_vin(&slashed.record);
        verify_reinstate_bond_post(
            &vin,
            Some(slashed.record.bonded_total.to_raw()),
            HoldingsKind::ShardSetCompact,
            &[join.served],
            &slashed.record.bad_intervals,
        )
        .expect("the wallet-side verify accepts the driver's reinstate");
        let reinstate_height = self.height();
        let reinstate_epoch = self.schedule.epoch_at_height(reinstate_height.to_raw());
        let riding = {
            let spender = Spender::on(self.drive.scenario.network_id(), &self.drive.chain);
            spender.spend_coinbase_posting(
                self.drive.scenario.wallet(),
                BlockHeight::from_raw(FIRST_POST_COINBASE + 1),
                reinstate_height,
                FEE,
                Some(&join.persona.reinstate(&slashed.record)),
            )
        };
        let reinstated = self
            .drive
            .connect(vec![riding])
            .await
            .expect("the reinstate connects");
        let write = &reinstated.archival.records()[0];
        assert_eq!(write.persona(), &join.persona.id());
        assert_eq!(write.kind(), RecordWriteKind::Update);
        assert_eq!(
            write.record().bad_intervals,
            vec![BadInterval {
                start_epoch: slashed.slash_epoch,
                end_exclusive: reinstate_epoch + 1,
            }]
        );
        assert_eq!(
            write.record().holdings,
            slashed.record.holdings,
            "holdings unchanged"
        );
        assert_eq!(
            write.record().bonded_total,
            slashed.record.bonded_total,
            "zero money"
        );
        // FN-DSA increment 3: the record carries the receipt key its join
        // committed — through the slash that opened the interval, and
        // through this Reinstate, which closes it in place.
        assert_eq!(
            slashed.record.receipt_sign_pk,
            join.persona.receipt_key(),
            "a slash does not touch the receipt key"
        );
        assert_eq!(
            write.record().receipt_sign_pk,
            join.persona.receipt_key(),
            "a Reinstate does not touch the receipt key"
        );
        let written = write.record().clone();
        let stored = record_of(&self.drive.scenario, &join.persona).await;
        assert_eq!(stored, written, "the store holds the post-image");
        Reinstated {
            stored,
            reinstate_epoch,
        }
    }

    /// J18's two belts, then J16's cooldown refusal, all at the same height;
    /// a refused block leaves the chain where it was. The reinstates ride
    /// the third post coinbase and the release that one and the fourth.
    async fn assert_j18_belts_and_the_early_release(
        &mut self,
        join: &Joined,
        slashed: &Slashed,
        reinstated: &Reinstated,
    ) {
        let height = self.height();
        let after_close = reinstated.reinstate_epoch + 1;
        let (no_open_interval, holdings_changed, early_release) = {
            let spender = Spender::on(self.drive.scenario.network_id(), &self.drive.chain);
            let riding = |bond| {
                spender.spend_coinbase_posting(
                    self.drive.scenario.wallet(),
                    BlockHeight::from_raw(FIRST_POST_COINBASE + 2),
                    height,
                    FEE,
                    Some(&bond),
                )
            };
            let no_open_interval = riding(join.persona.reinstate(&reinstated.stored));
            let mut before_slash = reinstated.stored.clone();
            before_slash.holdings = Holdings::shard_set(
                [join.unserved, join.served]
                    .iter()
                    .map(|&s| HeldShard {
                        shard: ShardId::from_raw(s),
                        add_epoch: SettlementEpoch::from_raw(join.join_epoch),
                    })
                    .collect(),
            )
            .expect("two shards");
            before_slash.bad_intervals = slashed.record.bad_intervals.clone();
            let holdings_changed = riding(join.persona.reinstate(&before_slash));
            let current = self.schedule.epoch_at_height(height.to_raw());
            assert!(
                current < after_close + RELEASE_COOLDOWN_EPOCHS,
                "the release lists inside the cooldown ({current} < {after_close} + {RELEASE_COOLDOWN_EPOCHS})"
            );
            let early_release = spender.spend_coinbases_posting(
                self.drive.scenario.wallet(),
                &RELEASE_COINBASES,
                height,
                FEE,
                &join
                    .persona
                    .release(reinstated.stored.bonded_total.to_raw()),
            );
            (no_open_interval, holdings_changed, early_release)
        };
        refused_at(
            self.drive.connect(vec![no_open_interval]).await,
            CenRow::J18,
            at_post(0),
        );
        refused_at(
            self.drive.connect(vec![holdings_changed]).await,
            CenRow::J18,
            at_post(0),
        );
        refused_at(
            self.drive.connect(vec![early_release]).await,
            CenRow::J16,
            at_release(0),
        );
    }

    /// J16's accept over a served anchor. The anchor is the last epoch in
    /// which a draw on the kept shard passed: the persona serves through
    /// `after_close` and withholds after it. The slash fold settles
    /// `after_close` in the block at its deadline, and the next block is the
    /// first of the cooldown's boundary epoch: the L16 pin at the shipped
    /// constants. A Release in the deadline block is refused on the
    /// cooldown; the next block's, judged against the folded parent, is
    /// admitted.
    async fn assert_j16_accepts_over_the_served_anchor(
        &mut self,
        join: &Joined,
        reinstated: &Reinstated,
    ) {
        let anchor = reinstated.reinstate_epoch + 1;
        self.serve(
            join,
            anchor,
            BlockHeight::from_raw(self.schedule.open_height(anchor + 1)),
        )
        .await;
        let boundary = self.schedule.slash_deadline_height(anchor);
        assert_eq!(self.schedule.epoch_at_height(boundary), anchor + 1);
        assert_eq!(
            self.schedule.epoch_at_height(boundary + 1),
            anchor + RELEASE_COOLDOWN_EPOCHS,
            "the block after the anchor's deadline opens the cooldown's boundary epoch"
        );
        while self.height().to_raw() < boundary {
            let block = self
                .drive
                .connect(Vec::new())
                .await
                .expect("empty blocks land");
            assert!(
                block.archival.slashes().is_empty(),
                "a persona serving past its closed interval is not slashed again (height {})",
                block.height
            );
        }
        // Each release is built over the chain it rides and before the mine
        // that follows it (the spender borrows the wallet, `mine_listing` the
        // scenario); the deadline block lands between the two.
        let full_release = join
            .persona
            .release(reinstated.stored.bonded_total.to_raw());
        let at_deadline = Spender::on(self.drive.scenario.network_id(), &self.drive.chain)
            .spend_coinbases_posting(
                self.drive.scenario.wallet(),
                &RELEASE_COINBASES,
                BlockHeight::from_raw(boundary),
                FEE,
                &full_release,
            );
        refused_at(
            self.drive.connect(vec![at_deadline]).await,
            CenRow::J16,
            at_release(0),
        );
        let settling = self
            .drive
            .connect(Vec::new())
            .await
            .expect("the deadline block lands");
        assert_eq!(settling.height, BlockHeight::from_raw(boundary));
        assert!(
            settling.archival.slashes().is_empty(),
            "nothing to slash at the anchor's deadline"
        );
        let past_boundary = Spender::on(self.drive.scenario.network_id(), &self.drive.chain)
            .spend_coinbases_posting(
                self.drive.scenario.wallet(),
                &RELEASE_COINBASES,
                BlockHeight::from_raw(boundary + 1),
                FEE,
                &full_release,
            );
        let released = self
            .drive
            .connect(vec![past_boundary])
            .await
            .unwrap_or_else(|outcome| {
                panic!(
                    "the release connects at the cooldown's boundary with the anchor settled: {outcome}"
                )
            });
        for row in [CenRow::J13, CenRow::J16] {
            assert!(
                released.judged_by.contains(&row),
                "{row} judged the release"
            );
        }
        let write = &released.archival.records()[0];
        assert_eq!(write.persona(), &join.persona.id());
        assert_eq!(write.kind(), RecordWriteKind::Update);
        assert_eq!(write.record().bonded_total, AtomicUnits::ZERO);
        assert_eq!(
            write.record().holdings,
            Holdings::shard_set(Vec::new()).expect("empty"),
            "a release empties the holdings"
        );
        assert_eq!(
            record_of(&self.drive.scenario, &join.persona).await,
            write.record().clone(),
            "the store holds the post-image"
        );
    }

    /// Leave a pass of `join`'s persona in flight: signed, its bundle
    /// queued, and no block admitting it yet.
    ///
    /// A try places a window of `W₂` blocks in an epoch `L` as `place`
    /// says. The Release that follows reads its cooldown's anchor from the
    /// epochs `release_last_served` reads: `L` and `L + 1` after an
    /// `EpochEnd` window, `L − 1` and `L` after a `MidEpoch` one. So every
    /// draw from the first of those epochs up to the window is withheld,
    /// and the anchor cannot come from a pass recorded before the window.
    /// The window's blocks are mined with their bundles held back, each draw
    /// on a shard the persona holds a pass. The held bundles are then
    /// offered, and the chain is left one block short of admitting them.
    ///
    /// A window that draws on neither held shard is admitted as it stands.
    /// `MidEpoch` then tries the same epoch's next window while one fits.
    /// Otherwise the next epoch is served in full, so its row is not a
    /// miss, and the next try starts after it. Each try withholds at most
    /// one draw row per pair in each epoch it withholds, so no span of
    /// `n` epochs holds `m` misses (asserted from the parameters), and no
    /// number of tries reaches a slash. The number of tries is bounded
    /// only for the run's length.
    async fn hold_a_pass_in_flight(&mut self, join: &Joined, place: LateRead) -> InFlight {
        let held_shards = [
            ShardId::from_raw(join.served),
            ShardId::from_raw(join.unserved),
        ];
        let window = self
            .schedule
            .challenge_response_blocks()
            .expect("the settled epoch has a response window")
            .get();
        let passes_on_held =
            move |_: BlockHeight, target: &DrawTarget| held_shards.contains(&target.shard);
        let signers: [&shekyl_harness_spender::Persona; 1] = [&join.persona];
        // The epochs a try withholds: from the first epoch the Release's
        // cooldown reads, through the window's own.
        let withheld = match place {
            LateRead::EpochEnd => RELEASE_COOLDOWN_EPOCHS - 1,
            LateRead::MidEpoch => RELEASE_COOLDOWN_EPOCHS,
        };
        let (m, n) = (u64::from(FAILURE_WINDOW_M), u64::from(FAILURE_WINDOW_N));
        let period = withheld + 1;
        let most_misses = n / period * withheld + (n % period).min(withheld);
        assert!(
            most_misses < m,
            "{withheld} withheld epochs then one served can put {most_misses} misses in {n} epochs, a slash at {m}"
        );
        let start = self.height().to_raw();
        let last_try = join.join_epoch + 4 * n;
        // The first epoch the current try withholds.
        let mut first_withheld = join.join_epoch + 1;
        // The next window of the try's epoch, when the last one drew
        // nothing and another fits inside the epoch (`MidEpoch` only).
        let mut next_in_epoch: Option<u64> = None;
        loop {
            let epoch = first_withheld + withheld - 1;
            assert!(
                epoch <= last_try,
                "no try through epoch {last_try} drew on a held shard in a {place:?} window of {window} blocks"
            );
            let end = next_in_epoch.take().unwrap_or_else(|| match place {
                LateRead::EpochEnd => self.schedule.open_height(epoch + 1),
                // Clear of the epoch's first window.
                LateRead::MidEpoch => self.schedule.open_height(epoch) + 2 * window,
            });
            // Serve the epochs before the try, withhold from its first
            // epoch up to the window.
            self.serve_held(
                join,
                first_withheld - 1,
                BlockHeight::from_raw(end - window),
            )
            .await;
            let mut held = Vec::new();
            while self.height().to_raw() < end {
                let h = self.height();
                self.drive.scenario.commit_next(self.witness.commitment(h));
                let (block, admitted) = self
                    .drive
                    .connect_admitting(Vec::new())
                    .await
                    .unwrap_or_else(|outcome| panic!("block {h} lands: {outcome}"));
                assert!(admitted.is_empty(), "block {h} admits nothing held back");
                let parent = crate::chain_drive::block_at(
                    &self.drive.chain,
                    h.checked_sub_count(BlockCount::ONE).expect("a parent"),
                )
                .hash;
                if let Some(drawn) = bundle_for(
                    &self.drive.scenario,
                    parent,
                    &self.witness,
                    &signers,
                    &passes_on_held,
                    h,
                    block.hash,
                )
                .await
                {
                    held.push(drawn);
                }
            }
            let in_flight = held.iter().any(|drawn| !drawn.records.is_empty());
            for drawn in &held {
                let (reference, body) = self
                    .witness
                    .assemble(&self.drive.scenario.network_id(), drawn);
                let offered = self
                    .drive
                    .scenario
                    .connector()
                    .ask(OfferBundle {
                        reference,
                        body,
                        source: shekyl_chain_store::store::BundleSource::ThisNode,
                    })
                    .await
                    .expect("the connector answers");
                assert!(
                    matches!(offered, BundleOffered::Queued { h, .. } if h == drawn.kept.h),
                    "the held bundle for block {} is queued: {offered:?}",
                    drawn.kept.h
                );
            }
            assert_eq!(self.height().to_raw(), end);
            if in_flight {
                let from = usize::try_from(start).expect("small");
                assert!(
                    self.drive.chain[from..]
                        .iter()
                        .all(|block| block.archival.slashes().is_empty()),
                    "no slash landed while the tries withheld draws"
                );
                return InFlight {
                    epoch,
                    // The persona answered its last read no later than the
                    // tip the window ended on.
                    stopped: BlockHeight::from_raw(end - 1),
                    held: held.len(),
                };
            }
            let (_, admitted) = self
                .drive
                .connect_admitting(Vec::new())
                .await
                .expect("the admitting block lands");
            assert_eq!(admitted.len(), held.len(), "every held bundle is admitted");
            if matches!(place, LateRead::MidEpoch) {
                // The window after the admitting block, while the wait for a
                // pass held in it would still end inside this epoch.
                let after = end + 1 + window;
                let ends_inside =
                    last_passes_recorded_from(BlockHeight::from_raw(after - 1), self.schedule)
                        .is_some_and(|ready| {
                            ready.to_raw() + 1 < self.schedule.open_height(epoch + 1)
                        });
                if ends_inside {
                    next_in_epoch = Some(after);
                    continue;
                }
            }
            // The epoch after the try is served in full.
            first_withheld = epoch + 2;
        }
    }

    /// The persona's full `Release`, built for the next block.
    async fn full_release(&self, join: &Joined) -> shekyl_wire::Transaction {
        let bonded = record_of(&self.drive.scenario, &join.persona)
            .await
            .bonded_total
            .to_raw();
        Spender::on(self.drive.scenario.network_id(), &self.drive.chain).spend_coinbases_posting(
            self.drive.scenario.wallet(),
            &RELEASE_COINBASES,
            self.height(),
            FEE,
            &join.persona.release(bonded),
        )
    }

    /// Whether epoch `epoch`'s issued-draw index holds a pass of `join`'s
    /// persona on a shard it holds: the passes `release_last_served` reads.
    fn pass_recorded(&self, join: &Joined, epoch: u64) -> bool {
        self.drive
            .scenario
            .store()
            .begin_read()
            .expect("snapshot")
            .issued_draws(SettlementEpoch::from_raw(epoch), EpochFloor::NONE)
            .expect("the index reads")
            .iter()
            .any(|draw| {
                draw.persona == join.persona.id()
                    && [join.served, join.unserved].contains(&draw.shard.to_raw())
                    && draw.state.passed
            })
    }
}

/// Where the last read a persona serves sits in its epoch.
#[derive(Clone, Copy, Debug)]
enum LateRead {
    /// In the epoch's last `W₂` blocks, so its pass can be recorded in the
    /// next epoch.
    EpochEnd,
    /// In a window of `W₂` blocks inside the epoch: clear of its first
    /// window, and early enough that the producer's wait for the pass ends in
    /// the same epoch. The epoch's windows are tried in turn until one draws
    /// on a held shard.
    MidEpoch,
}

/// A pass signed and not yet recorded ([`SlashChain::hold_a_pass_in_flight`]).
struct InFlight {
    /// The epoch of the pass's draw.
    epoch: u64,
    /// The tip the persona stopped serving at.
    stopped: BlockHeight,
    /// How many bundles the next block admits.
    held: usize,
}

/// How the slash chain's connects are judged.
pub(crate) enum ConnectMode {
    /// Connect each block once.
    Straight,
    /// Pop and reconnect each block after the fill.
    RoundTrip,
}

/// What a round-tripped run counted. Both are zero for [`ConnectMode::Straight`].
pub(crate) struct SlashRun {
    pub trips: u64,
    pub boundaries: u64,
}

/// The slash chain, one phase at a time (module docs). `mode` selects
/// whether each connect after the fill is popped and connected again.
pub(crate) async fn run_slash_chain(mode: ConnectMode) -> SlashRun {
    let name = match mode {
        ConnectMode::Straight => "slice-8-reinstate",
        ConnectMode::RoundTrip => "archival-pop-reinstate",
    };
    let mut chain = SlashChain::open(name).await;
    if matches!(mode, ConnectMode::RoundTrip) {
        chain.drive.round_trip_from_here().await;
    }
    let join = chain.join_two_shards().await;
    let slashed = chain.slash_the_unserved_shard(&join, None).await;
    let reinstated = chain
        .reinstate_and_match_the_wallet_verify(&join, &slashed)
        .await;
    chain
        .assert_j18_belts_and_the_early_release(&join, &slashed, &reinstated)
        .await;
    chain
        .assert_j16_accepts_over_the_served_anchor(&join, &reinstated)
        .await;
    let run = SlashRun {
        trips: chain.drive.trips(),
        boundaries: chain.drive.boundaries(),
    };
    chain.drive.close().await;
    run
}

/// The slash chain, one phase at a time. A refusal names the phase in the
/// stack: the chain is not re-mined as separate tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills two shards with real proofs; minutes; run by nightly.yml's chain-ingest-ignored job"]
async fn the_slash_chain_judges_each_row_on_one_record() {
    let _lane = crate::test_support::lane_time!();
    run_slash_chain(ConnectMode::Straight).await;
}

/// The late slash, forced. The chain rests through the third epoch of the
/// failure window: no bundle is filed in it, so the unserved pair is
/// issued no counted draws there and the epoch is no observation. The
/// slash is then not at `E_join + m`: it waits for the `m`-th miss, at
/// least one epoch later, and lands in that epoch's pass
/// (`slash_the_unserved_shard` reads every pass on the way). The other two
/// slash-chain tests meet a short epoch only when the draws leave a pair
/// short; this one always has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills two shards with real proofs; minutes; run by nightly.yml's chain-ingest-ignored job"]
async fn a_slash_waits_out_an_epoch_with_no_observation() {
    let _lane = crate::test_support::lane_time!();
    let mut chain = SlashChain::open("slice-8-late-slash").await;
    // Keep the first block of the observed epoch reachable from its slash deadline.
    chain
        .drive
        .scenario
        .retain_undo(BlockCount::from_raw(chain.schedule.blocks().get() - 1))
        .await;
    let join = chain.join_two_shards().await;
    let rested = join.join_epoch + 3;
    let slashed = chain.slash_the_unserved_shard(&join, Some(rested)).await;
    assert!(
        slashed.slash_epoch > join.join_epoch + failure_window_epochs(),
        "the rested epoch added no miss, so the slash is late: epoch {} after a join in {}",
        slashed.slash_epoch,
        join.join_epoch
    );
    // CVP-D6: change the history of service and settle the same epoch again.
    let epoch = SettlementEpoch::from_raw(slashed.slash_epoch);
    let deadline = chain.schedule.slash_deadline_height(slashed.slash_epoch);
    let rows = |chain: &SlashChain| {
        let store = chain.drive.scenario.store();
        let snap = store.begin_read().unwrap();
        let floor = EpochFloor::under(chain.height(), chain.schedule);
        let member = snap
            .market_member(&join.persona.id(), epoch, floor)
            .unwrap();
        let price = snap
            .r_market(ShardId::from_raw(join.unserved), epoch, floor)
            .unwrap();
        let sigma = snap.sigma_work(epoch, floor).unwrap();
        (
            member.map(shekyl_types::archival::ServedCount::get),
            price.map(shekyl_types::archival::RMarket::to_raw),
            sigma.map(shekyl_types::archival::SigmaWorkMilli::to_raw),
        )
    };
    assert_eq!(
        rows(&chain),
        (None, Some(0), Some(0)),
        "the slash excludes the only persona"
    );
    let fork = BlockHeight::from_raw(chain.schedule.open_height(slashed.slash_epoch));
    let pop = chain.drive.scenario.rewind_to(fork).await.unwrap();
    assert_eq!(
        pop.popped(),
        deadline - fork.to_raw(),
        "the old settlement popped"
    );
    chain.drive.chain.retain(|block| block.height <= fork);
    assert_eq!(
        rows(&chain),
        (None, None, None),
        "the epoch's rows went with the old branch"
    );
    chain
        .serve_held(
            &join,
            slashed.slash_epoch,
            BlockHeight::from_raw(deadline + 1),
        )
        .await;
    let pass = &chain.drive.chain.last().unwrap().archival;
    assert!(
        pass.slashes().is_empty(),
        "the alternative served both holdings"
    );
    let (member, price, sigma) = rows(&chain);
    assert!(member.is_some());
    assert_eq!(price, Some(1));
    assert!(sigma.is_some_and(|work| work > 0));
    chain.drive.close().await;
}

/// The pin of accepted consensus behaviour (ruled 2026-12-23): consensus
/// admits a Release that connects before its persona's last passes are
/// recorded, and those passes then settle nothing.
///
/// The cooldown's anchor is read from the issued-draw index
/// (`release_last_served`), and a pass is in that index only once a block
/// admits its bundle, up to `W₂` blocks after its draw. So in the first
/// `W₂` blocks of `L + 1` a persona whose every pass of `L` is still in
/// flight reads no anchor, and J16 admits its Release.
///
/// The pass is admitted, in the Release's own block, and is in the index:
/// the persona served in `L`. The fold of `L` then counts none of its
/// draws (`holds_shard_at` answers not-held for a released record at
/// every height) and writes no settlement row for it. No consensus rule
/// closes this: one that refused a Release over an open draw could hold a
/// stopped persona's bond for good. The wait is the producer's
/// (`shekyl_archival_retention::last_passes_recorded`), and
/// `a_release_held_for_its_last_passes_meets_the_cooldown` is the chain
/// that producer leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills two shards with real proofs; minutes; run by nightly.yml's chain-ingest-ignored job"]
async fn consensus_admits_a_release_that_outruns_its_last_passes() {
    let _lane = crate::test_support::lane_time!();
    let mut chain = SlashChain::open("release-over-a-pass-in-flight").await;
    let join = chain.join_two_shards().await;
    let late = chain.hold_a_pass_in_flight(&join, LateRead::EpochEnd).await;
    assert!(
        !last_passes_recorded(late.stopped, late.stopped, chain.schedule),
        "the producer's wait is not over at the tip the persona stopped on"
    );

    let release = chain.full_release(&join).await;
    let (released, admitted) = chain
        .drive
        .connect_admitting(vec![release])
        .await
        .unwrap_or_else(|outcome| {
            panic!("the release connects over a pass still in flight: {outcome}")
        });
    assert_eq!(
        admitted.len(),
        late.held,
        "the release's block admits every held bundle"
    );
    assert!(released.judged_by.contains(&CenRow::J16), "J16 judged it");
    let write = &released.archival.records()[0];
    assert_eq!(write.persona(), &join.persona.id());
    assert_eq!(write.record().bonded_total, AtomicUnits::ZERO);
    assert!(
        chain.pass_recorded(&join, late.epoch),
        "epoch {}'s index holds the persona's pass, admitted after the parent the Release was judged on",
        late.epoch
    );

    let deadline = chain.schedule.slash_deadline_height(late.epoch);
    chain
        .drive
        .advance_to(BlockHeight::from_raw(deadline + 1))
        .await;
    let pass = &chain.drive.chain[usize::try_from(deadline).expect("small")].archival;
    let rows: Vec<_> = pass
        .settlements()
        .iter()
        .filter(|s| s.persona == join.persona.id() && s.epoch.to_raw() == late.epoch)
        .map(|s| (s.shard.to_raw(), s.row.outcome()))
        .collect();
    assert!(
        rows.is_empty(),
        "the fold of epoch {} settles nothing for the released persona, its pass included: {rows:?}",
        late.epoch
    );
    assert!(pass.slashes().is_empty(), "and slashes nothing");
    chain.drive.close().await;
}

/// The chain a producer that waits leaves (ruled 2026-12-23): a persona
/// that served a read in the middle of an epoch, stopped inside `W₂` of
/// it, and posted no Release until `L + W₂` blocks past the stop
/// (`last_passes_recorded`, the wallet's exit-readiness check).
///
/// By then a block has admitted the pass. The cooldown's anchor is the
/// epoch it was earned in, read from the same state the wait was judged
/// on, and J16 refuses the Release: the cooldown counts the late pass.
/// The same Release one block after the stop is the one
/// `consensus_admits_a_release_that_outruns_its_last_passes` shows
/// consensus admitting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fills two shards with real proofs; minutes; run by nightly.yml's chain-ingest-ignored job"]
async fn a_release_held_for_its_last_passes_meets_the_cooldown() {
    let _lane = crate::test_support::lane_time!();
    let mut chain = SlashChain::open("release-held-for-a-pass-in-flight").await;
    let join = chain.join_two_shards().await;
    let late = chain.hold_a_pass_in_flight(&join, LateRead::MidEpoch).await;
    assert!(
        !chain.pass_recorded(&join, late.epoch),
        "the pass is in flight when the persona stops"
    );

    // The producer waits. The next block admits the held bundles, well
    // inside the wait.
    let ready_from = last_passes_recorded_from(late.stopped, chain.schedule)
        .expect("the settled schedule's reach fits");
    let (_, admitted) = chain
        .drive
        .connect_admitting(Vec::new())
        .await
        .expect("the admitting block lands");
    assert_eq!(admitted.len(), late.held, "every held bundle is admitted");
    assert!(
        chain.height() <= ready_from,
        "the pass is recorded before the wait ends"
    );
    chain
        .drive
        .advance_to(BlockHeight::from_raw(ready_from.to_raw() + 1))
        .await;
    let tip = chain
        .height()
        .checked_sub_count(BlockCount::ONE)
        .expect("a tip");
    assert_eq!(tip, ready_from);
    assert!(
        last_passes_recorded(late.stopped, tip, chain.schedule),
        "the wait is over at the tip the Release is built on"
    );
    assert!(
        !last_passes_recorded(
            late.stopped,
            tip.checked_sub_count(BlockCount::ONE).expect("a parent"),
            chain.schedule
        ),
        "and not a block earlier"
    );
    assert!(
        chain.pass_recorded(&join, late.epoch),
        "the state the wait ends on holds the pass"
    );

    let current = chain.schedule.epoch_at_height(chain.height().to_raw());
    assert_eq!(
        current, late.epoch,
        "mid-epoch: the wait ends in the epoch the pass was earned in"
    );
    let release = chain.full_release(&join).await;
    refused_at(
        chain.drive.connect(vec![release]).await,
        CenRow::J16,
        at_release(0),
    );
    assert_ne!(
        record_of(&chain.drive.scenario, &join.persona)
            .await
            .bonded_total,
        AtomicUnits::ZERO,
        "the bond stands: the cooldown runs from the late pass's epoch"
    );
    chain.drive.close().await;
}
