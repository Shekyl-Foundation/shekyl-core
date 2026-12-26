// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain M's measured epoch (`CHAIN_FORGE.md` `CF-7`, `CF-E35`).
//!
//! At each block the admission controller chooses which held bundles the
//! block admits. A section at the budget is a measured block, offered
//! beside its control. Anything else is ballast offering those bundles.
//! The section budget the plan states is held to `section_budget` at the
//! plan's `D` and to the mature network's at the shipped epoch.

use shekyl_archival_retention::bundle::section_budget;
use shekyl_archival_retention::{archival_params, MATURE_NETWORK_PAIRS};
use shekyl_chain_forge::{
    is_max_bundle_event, max_bundle_eve_event, max_bundle_event, Branch, EventRecord, MeasuredShape,
};
use shekyl_chain_ingest::admitted_draws::{bundle_for, every_draw_passes, DrawnBundle};
use shekyl_chain_ingest::chain_drive::Driven;
use shekyl_chain_ingest::connector::{BundleOffered, OfferBundle};
use shekyl_chain_ingest::priced::{assert_priced, fee_at, SIZING_FEE};
use shekyl_chain_ingest::scenario::Mined;
use shekyl_chain_ingest::scenario_shard::ClosedShard;
use shekyl_chain_rules::SettlementEpochBlocks;
use shekyl_harness_spender::{MinerWallet, Owner, Persona};
use shekyl_types::{BlockCount, BlockHeight};
use shekyl_wire::transaction::COINBASE_RESERVE;
use shekyl_wire::Transaction;

use super::admission::{Admission, Admit, Controller, Held};
use super::ballast::{design_load, layers_of, no_ballast, Inputs, WatchedOutput};
use super::{Built, BuiltKind, Forge, ForgeFault};

/// A measured block's plan: the section, the spends, and the limit the
/// block is held to once it has connected.
struct Measured {
    /// The held bundles the block admits, in height order.
    section: Vec<DrawnBundle>,
    /// Spends of the measured shape.
    spends: Vec<Transaction>,
    /// The design-load limit the block fills to.
    limit: u64,
    /// One spend's weight. One more spend would cross [`Self::limit`].
    spend_weight: u64,
}

/// The section budget at `pairs` drawable pairs on `schedule`'s epoch,
/// held equal to the mature network's at the shipped epoch: the section
/// `PB-D1`'s shape 8 is pass/fail at.
///
/// # Errors
///
/// [`ForgeFault::Plan`] when the plan's `D` gives another budget.
pub fn plan_section_budget(pairs: u64, epoch_blocks: u64) -> Result<u64, ForgeFault> {
    let params = archival_params();
    let at = |d: u64, seb: u64| -> Result<u64, ForgeFault> {
        let seb = SettlementEpochBlocks::new(seb)
            .ok_or_else(|| ForgeFault::Plan(format!("{seb} is not an epoch length")))?;
        Ok(section_budget(params, d, seb).get())
    };
    let planned = at(pairs, epoch_blocks)?;
    let mature = at(
        u64::from(MATURE_NETWORK_PAIRS),
        params.settlement_epoch_blocks,
    )?;
    if planned == mature {
        Ok(planned)
    } else {
        Err(ForgeFault::Plan(format!(
            "{pairs} drawable pairs give a section budget of {planned} at {epoch_blocks} blocks an \
             epoch; the mature network's is {mature}"
        )))
    }
}

/// The controller's view of a held bundle: its block and its charge.
fn held_of(bundle: &DrawnBundle) -> Held {
    Held {
        h: bundle.kept.h,
        charge: bundle.kept.charge(),
    }
}

impl Forge {
    /// [`Action::MaxBundle`]: serve the drawn epoch, ballast in every block,
    /// until `sections` blocks have each admitted a section of `budget`
    /// draws. Returns each measured block's event and its parent's, and
    /// the shards the epoch's blocks closed.
    ///
    /// Which held bundles a block admits is `admission`'s: the controller
    /// (`executor/admission.rs`), or, as the negative control, every one
    /// held. Every number it reads is production's on the chain as it
    /// stands: a bundle's charge is its block's count, and after each block
    /// the count and the shortfall it was computed from are the store's
    /// record of the block (`block_draws`). The forging stops at the first
    /// block after which the sections left cannot be formed.
    ///
    /// A measured block admits its section and lists the measured shape;
    /// beside it the same block without the section, its control, is
    /// offered on a branch of its own, so `PB-D1` times the section's share
    /// directly.
    ///
    /// [`Action::MaxBundle`]: shekyl_chain_forge::Action::MaxBundle
    pub(super) async fn max_bundle(
        &mut self,
        sections: u32,
        budget: u64,
        measured: &MeasuredShape,
        admission: Admission,
    ) -> Result<(Vec<(String, BlockHeight)>, Vec<ClosedShard>), ForgeFault> {
        let mut recorded = Vec::new();
        let (drawn, open, last) = self.drawn_epoch()?;
        if self.connecting() != open {
            return Err(ForgeFault::Plan(format!(
                "a max-bundle step starts at the drawn epoch's open, block {open}; the next block \
                 is {}",
                self.connecting()
            )));
        }
        let seb = self.schedule.blocks().get();
        let window = self
            .schedule
            .challenge_response_blocks()
            .ok_or_else(|| ForgeFault::Plan("the schedule has no response window".into()))?
            .get();
        let pairs: u64 = self
            .personas
            .values()
            .map(|joined| joined.shards.len() as u64)
            .sum();
        let derived = plan_section_budget(pairs, seb)?;
        if budget != derived {
            return Err(ForgeFault::Plan(format!(
                "the plan's section budget is {budget}; {pairs} drawable pairs give {derived}"
            )));
        }
        let control = Controller::new(budget, window);
        let witness = self.witness();
        let network = self.scenario().network_id();
        let mut held: Vec<DrawnBundle> = Vec::new();
        let mut events = Vec::new();
        let mut measured_count = 0u32;
        while measured_count < sections {
            let h = self.connecting();
            if self.schedule.epoch_at(h) != drawn {
                return Err(ForgeFault::Plan(format!(
                    "{measured_count} of {sections} sections by the end of epoch {}",
                    drawn.to_raw()
                )));
            }
            let lapsed: Vec<BlockHeight> = held
                .extract_if(.., |bundle| control.closes(bundle.kept.h) < h)
                .map(|bundle| bundle.kept.h)
                .collect();
            if !lapsed.is_empty() {
                eprintln!("forge: max-bundle block {h}: lapsed unadmitted {lapsed:?}");
            }
            let holding: Vec<Held> = held.iter().map(held_of).collect();
            let admit = control
                .admit(admission, h, &holding)
                .map_err(|fault| ForgeFault::Plan(fault.to_string()))?;
            let take = |held: &mut Vec<DrawnBundle>, heights: &[BlockHeight]| -> Vec<DrawnBundle> {
                held.extract_if(.., |bundle| heights.contains(&bundle.kept.h))
                    .collect()
            };
            let facts = self
                .scenario()
                .facts()
                .await
                .map_err(|fault| ForgeFault::Plan(format!("the connector's facts: {fault}")))?;
            let (listed, plan, admitted, measured_fill) = match admit {
                Admit::Section(heights) => {
                    let section = take(&mut held, &heights);
                    let built = self.measured_block(section, measured).await?;
                    Self::assert_section(&built.section, budget, h)?;
                    for bundle in &built.section {
                        self.offer(&witness, network, bundle).await;
                    }
                    let Measured {
                        section,
                        spends,
                        limit,
                        spend_weight,
                    } = built;
                    (spends, None, section, Some((limit, spend_weight)))
                }
                Admit::Ballast(heights) => {
                    let bundles = take(&mut held, &heights);
                    let plan = self.ballast_block(0, Inputs::Pool).await?;
                    let listed = self.build_ballast(&plan)?;
                    for bundle in &bundles {
                        self.offer(&witness, network, bundle).await;
                    }
                    (listed, Some(plan), bundles, None)
                }
            };
            let section = measured_fill.is_some();
            let control_listed = section.then(|| listed.clone());
            let (block, block_closes) = self
                .connect_serving(&witness, listed, admitted.len())
                .await?;
            recorded.extend(block_closes);
            if let Some(plan) = &plan {
                Self::held_to(&block, plan)?;
            }
            if let Some((limit, spend_weight)) = measured_fill {
                Self::hold_measured(&block, limit, spend_weight)?;
                measured_count += 1;
                events.push((
                    max_bundle_eve_event(measured_count),
                    h.checked_sub_count(BlockCount::ONE)
                        .expect("the drawn epoch opens above genesis"),
                ));
                events.push((max_bundle_event(measured_count), h));
                let now = shekyl_types::Timestamp::from_raw(block.template.block.header.timestamp);
                let control_listed =
                    control_listed.expect("a measured block keeps the bodies its control omits");
                let sibling = self
                    .scenario()
                    .sibling_template(&facts, now, &control_listed)
                    .map_err(|fault| ForgeFault::Plan(format!("block {h}'s control: {fault}")))?;
                self.controls
                    .push_back((h, sibling.block, sibling.transactions));
            }
            // The block's own draws, held; and production's record of it.
            let signers: Vec<&Persona> = self.personas.values().map(|j| &j.persona).collect();
            let drawn_bundle = bundle_for(
                self.scenario.as_ref().expect("home"),
                block.template.block.header.previous,
                &witness,
                &signers,
                &every_draw_passes,
                h,
                block.hash,
            )
            .await;
            let row = self
                .scenario()
                .read_chain(move |view, _| {
                    shekyl_chain_rules::ChainView::block_draws(
                        view,
                        h,
                        shekyl_chain_rules::BlockDrawsFloor::NONE,
                    )
                })
                .await
                .map_err(|fault| ForgeFault::Plan(format!("block {h}'s draw row: {fault:?}")))?
                .ok_or_else(|| ForgeFault::Plan(format!("block {h} recorded no draw row")))?;
            let count = u64::from(row.count);
            if drawn_bundle
                .as_ref()
                .map_or(0, |bundle| bundle.kept.charge())
                != count
            {
                return Err(ForgeFault::Plan(format!(
                    "block {h}'s bundle charges {:?}; its row counts {count}",
                    drawn_bundle.as_ref().map(|bundle| bundle.kept.charge())
                )));
            }
            eprintln!(
                "forge: max-bundle block {h}: count {count}, shortfall {}, issued {}, admitted \
                 {}{:?}, held {:?}",
                row.shortfall,
                row.issued_short,
                if section { "section " } else { "" },
                admitted
                    .iter()
                    .map(|bundle| (bundle.kept.h.to_raw(), bundle.kept.charge()))
                    .collect::<Vec<_>>(),
                held.iter()
                    .map(|bundle| (bundle.kept.h.to_raw(), bundle.kept.charge()))
                    .collect::<Vec<_>>()
            );
            if let Some(bundle) = drawn_bundle {
                if bundle.kept.support.count() != 0 {
                    return Err(ForgeFault::Plan(format!(
                        "block {h} drew {} support seats; chain M holds no complete tree",
                        bundle.kept.support.count()
                    )));
                }
                held.push(bundle);
            }
            if measured_count < sections {
                let holding: Vec<Held> = held.iter().map(held_of).collect();
                control
                    .check(
                        h,
                        count,
                        row.shortfall,
                        &holding,
                        last,
                        sections - measured_count,
                    )
                    .map_err(|stopped| ForgeFault::Plan(stopped.to_string()))?;
            }
        }
        Ok((events, recorded))
    }

    /// Offer `bundle` to the queue, which must take it.
    async fn offer(
        &mut self,
        witness: &shekyl_chain_ingest::admitted_draws::DriverWitness,
        network: shekyl_network::NetworkId,
        bundle: &DrawnBundle,
    ) {
        let (reference, body) = witness.assemble(&network, bundle);
        let h = bundle.kept.h;
        let offered = self
            .scenario()
            .connector()
            .ask(OfferBundle {
                reference,
                body,
                source: shekyl_chain_store::store::BundleSource::ThisNode,
            })
            .await
            .expect("the connector answers");
        assert!(
            matches!(offered, BundleOffered::Queued { h: queued, .. } if queued == h),
            "the bundle for block {h} is queued: {offered:?}"
        );
    }

    /// Every record of `section` is a pass, the charges sum to `budget`,
    /// and none carries a support record: a section at its full budget
    /// whose every draw is served (`CF-R22`).
    fn assert_section(
        section: &[DrawnBundle],
        budget: u64,
        h: BlockHeight,
    ) -> Result<(), ForgeFault> {
        let charge: u64 = section.iter().map(|bundle| bundle.kept.charge()).sum();
        let records: usize = section.iter().map(|bundle| bundle.records.len()).sum();
        let all_pass = section.iter().all(|bundle| {
            bundle.kept.passes.popcount() == bundle.kept.passes.count()
                && bundle.records.len()
                    == usize::try_from(bundle.kept.passes.count()).expect("a count fits")
        });
        if charge != budget || records as u64 != budget || !all_pass {
            return Err(ForgeFault::Plan(format!(
                "block {h}'s section: charge {charge}, records {records}, every draw served \
                 {all_pass}; the budget is {budget}"
            )));
        }
        Ok(())
    }

    /// A measured block's spends: the shape the plan reads at the chain's
    /// layers, as many as the design-load limit holds.
    async fn measured_block(
        &mut self,
        section: Vec<DrawnBundle>,
        shape: &MeasuredShape,
    ) -> Result<Measured, ForgeFault> {
        let connecting = self.connecting();
        let params = shekyl_economics::economic_params();
        let rate = self.scenario().connecting_default_rate().await;
        let coinbase = self.tip_coinbase_weight();
        let wallet = MinerWallet::harness_regtest();
        let outputs = usize::try_from(shape.outputs).expect("a count fits");
        // The layers, read off a sized ballast spend at this height.
        let ballast = self.ballast.as_mut().ok_or_else(no_ballast)?;
        ballast.sync(&self.chain);
        let probe = *ballast
            .pool
            .front()
            .ok_or_else(|| ForgeFault::Plan("the ballast's pool is empty".into()))?;
        let owner = Owner::miner(wallet);
        let probe_spend = ballast.spender.spend_owned(
            vec![ballast.spender.owned_input(&owner, probe.key, connecting)],
            connecting,
            SIZING_FEE,
            wallet.recipient(),
        );
        let layers = layers_of(&probe_spend)?;
        let inputs = usize::try_from(shape.inputs_at(layers).ok_or_else(|| {
            ForgeFault::Plan(format!("{} has no row for {layers} layers", shape.source))
        })?)
        .expect("a count fits");
        let first: Vec<_> = ballast
            .pool
            .iter()
            .take(inputs)
            .map(|watched| ballast.spender.owned_input(&owner, watched.key, connecting))
            .collect();
        let sized = ballast.spender.spend_owned_paying(
            first,
            connecting,
            SIZING_FEE,
            wallet.recipient(),
            outputs,
        );
        let fee = fee_at(&sized, rate);
        let weight = u64::try_from(sized.weight()).expect("a weight fits");
        let fee_probe = fee_at(&probe_spend, rate);
        let gated =
            shekyl_economics::block_weight_limit(design_load(layers, fee_probe, coinbase)?, params);
        let facts = self
            .scenario()
            .facts()
            .await
            .map_err(|fault| ForgeFault::Plan(format!("the connector's facts: {fault}")))?;
        let in_force = facts.medians.limit(params).to_raw();
        eprintln!(
            "forge: measured block {connecting}: {layers} layers, design-load limit {gated}, \
             limit in force {in_force}"
        );
        if in_force < gated {
            return Err(ForgeFault::Plan(format!(
                "measured block {connecting}: the limit in force {in_force} (effective median \
                 {}, long-term {}) is below the design-load limit {gated} at {layers} layers",
                facts.medians.effective_median.to_raw(),
                facts.medians.long_term_effective_median.to_raw()
            )));
        }
        let reserve = u64::try_from(COINBASE_RESERVE).expect("the reserve fits");
        let count = usize::try_from(gated.saturating_sub(reserve) / weight).expect("a count fits");
        let taken = self.ballast()?.take(count * inputs, connecting)?;
        let chunks: Vec<Vec<WatchedOutput>> = taken.chunks(inputs).map(<[_]>::to_vec).collect();
        let draws: Vec<_> = chunks
            .iter()
            .map(|_| {
                let spend = self.next_spend();
                self.seeds.spend(spend)
            })
            .collect();
        let ballast = self.ballast.as_mut().expect("checked above");
        let spender = &ballast.spender;
        let spends: Vec<Transaction> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunks
                .iter()
                .zip(draws)
                .map(|(chunk, seeds)| {
                    let sized = &sized;
                    scope.spawn(move || {
                        let owner = Owner::miner(wallet);
                        let sourced = chunk
                            .iter()
                            .map(|watched| spender.owned_input(&owner, watched.key, connecting))
                            .collect();
                        let body = spender.drawing(seeds).spend_owned_paying(
                            sourced,
                            connecting,
                            fee,
                            wallet.recipient(),
                            outputs,
                        );
                        assert_priced(&body, sized, rate);
                        body
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a measured spend builds"))
                .collect()
        });
        for (body, chunk) in spends.iter().zip(&chunks) {
            ballast.watch(body, connecting);
            self.built.push(Built {
                body: body.clone(),
                connecting,
                kind: BuiltKind::OwnedMany {
                    output_keys: chunk.iter().map(|watched| watched.key).collect(),
                },
            });
        }
        Ok(Measured {
            section,
            spends,
            limit: gated,
            spend_weight: weight,
        })
    }

    /// The measured block just mined is filled to the design-load limit:
    /// one more spend of its shape would cross it, and the limit in force
    /// holds it.
    fn hold_measured(block: &Mined, limit: u64, spend_weight: u64) -> Result<(), ForgeFault> {
        let weight = block.weights.weight.to_raw();
        let in_force = block
            .weights
            .medians
            .limit(shekyl_economics::economic_params())
            .to_raw();
        if weight > limit || weight + spend_weight <= limit || in_force < limit {
            return Err(ForgeFault::Plan(format!(
                "measured block {} weighs {weight}: design-load limit {limit}, limit in force \
                 {in_force}, spend {spend_weight}",
                block.height
            )));
        }
        Ok(())
    }

    /// Mine the next block listing `listed`, committed to `witness`, through
    /// the pool, admitting the `admits` bundles the queue holds for it.
    async fn connect_serving(
        &mut self,
        witness: &shekyl_chain_ingest::admitted_draws::DriverWitness,
        listed: Vec<Transaction>,
        admits: usize,
    ) -> Result<(Mined, Vec<ClosedShard>), ForgeFault> {
        let h = self.connecting();
        let mut drive = Driven::begin(
            self.scenario.take().expect("home"),
            std::mem::take(&mut self.chain),
        );
        drive.scenario.commit_next(witness.commitment(h));
        let connected = drive.connect_admitting_pooled(listed).await;
        let (scenario, chain) = drive.into_parts();
        self.scenario = Some(scenario);
        self.chain = chain;
        let (block, admitted) =
            connected.unwrap_or_else(|fault| panic!("block {h} connects: {fault}"));
        if admitted.len() != admits {
            return Err(ForgeFault::Plan(format!(
                "block {h} admitted {} bundles; {admits} were filed for it",
                admitted.len()
            )));
        }
        let closes = self.note_closes().await?;
        Ok((block, closes))
    }

    /// The events a max-bundle step named.
    ///
    /// A measured block is indexed at the corpus record of its own extend.
    /// Its eve is the record immediately before that extend: the store the
    /// block and its control connect onto. A control offered beside the
    /// parent therefore sits inside the eve, and the measured block is the
    /// next record. The eve stays on the main branch, at the parent's height.
    pub(super) fn measured_events(&self, named: Vec<(String, BlockHeight)>) -> Vec<EventRecord> {
        named
            .into_iter()
            .map(|(name, height)| {
                let (record, branch) = indexed_record(&name, height.to_raw(), &self.record_at);
                EventRecord {
                    name,
                    height: height.to_raw(),
                    branch: branch.to_string(),
                    record,
                }
            })
            .collect()
    }
}

/// Where `name` at `height` is indexed, given each height's extend record.
///
/// An eve takes the record before the next height's extend. With no
/// record between them that is the parent's extend. With a control
/// offered beside the parent, it is that offer.
fn indexed_record(name: &str, height: u64, record_at: &[(u64, Branch)]) -> (u64, Branch) {
    let index = usize::try_from(height).expect("a height fits");
    let (record, branch) = record_at[index];
    if !(is_max_bundle_event(name) && name.ends_with("-eve")) {
        return (record, branch);
    }
    let next = usize::try_from(height + 1).expect("a height fits");
    let (measured, _) = record_at[next];
    assert!(
        measured > record,
        "measured block at record {measured} is not after its eve at {record}"
    );
    (measured - 1, branch)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two measured blocks in a row put the parent's control between the
    /// parent's extend and the child. The child's eve is that offer, so
    /// the child is the next corpus record. A ballast parent has nothing
    /// between, and the eve is the parent's extend.
    #[test]
    fn an_eve_stops_at_the_record_before_its_measured_block() {
        let main = Branch::Main;
        let mut record_at = vec![(0, main); 7];
        record_at[5] = (20, main);
        record_at[6] = (22, main);
        assert_eq!(
            indexed_record("max-bundle-2-eve", 5, &record_at),
            (21, main)
        );
        assert_eq!(indexed_record("max-bundle-2", 6, &record_at), (22, main));
        record_at[6] = (21, main);
        assert_eq!(
            indexed_record("max-bundle-2-eve", 5, &record_at),
            (20, main)
        );
    }
}
