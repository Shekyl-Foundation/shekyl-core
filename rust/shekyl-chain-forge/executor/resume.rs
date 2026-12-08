// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A forging resumed from its chain's checkpoint (`CHAIN_FORGE.md` `CF-7`).
//!
//! The checkpoint is a named event of the hosted chain the plan forges. Its
//! store is the event's snapshot, built only by a replay of the pinned
//! corpus from genesis through the production connect path and held to the
//! pinned trace's digest there (`forged_snapshot`), as Chain L's scenarios
//! resume. The forging adopts that store and goes on with the plan's steps
//! after the event's.
//!
//! What a forging from genesis held at the event is derived from the chain
//! itself, never from a file the forge wrote: the corpus records below the
//! event are written again, the ledger's lines and the manifest's events
//! through it are the pinned chain's, the template counter continues from
//! the one the tip's coinbase was built with, and the ballast, the spends
//! and the joins are walked off the prefix's bodies
//! ([`Forge::walk_prefix`]). A resumed forging writes the same bytes as one
//! from genesis (`tests/forged_chain.rs`); the nightly still forges from
//! genesis and holds that to the pin.

use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use std::sync::Arc;

use shekyl_chain_forge::{hosted, Action, BlocksTxt, Branch, Line, Plan};
use shekyl_chain_ingest::forged_snapshot;
use shekyl_chain_ingest::scenario::{FreeHash, Scenario};
use shekyl_chain_ingest::scenario_shard::ClosedShard;
use shekyl_corpus::CorpusWriter;
use shekyl_harness_spender::Persona;
use shekyl_network::Network;
use shekyl_types::{BlockHeight, Timestamp};
use shekyl_wire::tx_extra::{TxExtraField, CONFORMING_DRAW_COMMITMENT};

use super::seeds::Seeds;
use super::{rules_for, Forge, ForgeFault, Joined, Options, CORPUS_FILE, FILL_FROM_COINBASE};

/// The template counter the tip's coinbase was built with: the first eight
/// bytes of its draw commitment, the rest the conforming commitment's, as a
/// block mined without a witness draw carries it (`build_template`).
fn tip_counter(tip: &shekyl_wire::block::Block) -> Result<u64, ForgeFault> {
    let fields = shekyl_wire::tx_extra::parse(&tip.miner_transaction.prefix.extra)
        .map_err(|fault| ForgeFault::Plan(format!("the tip's coinbase extra: {fault}")))?;
    let commitment = fields
        .iter()
        .find_map(|field| match field {
            TxExtraField::DrawCommitment(commitment) => Some(*commitment.as_bytes()),
            _ => None,
        })
        .ok_or_else(|| ForgeFault::Plan("the tip's coinbase carries no draw commitment".into()))?;
    if commitment[8..] != CONFORMING_DRAW_COMMITMENT.as_bytes()[8..] {
        return Err(ForgeFault::Plan(
            "the tip drew from a witness: its commitment carries no template counter".into(),
        ));
    }
    Ok(u64::from_le_bytes(
        commitment[..8].try_into().expect("eight bytes"),
    ))
}

impl Forge {
    /// Resume a forging of `plan` into `out` at its chain's event `event`.
    /// Returns the forging and the first step after the event's.
    ///
    /// # Errors
    ///
    /// [`ForgeFault`]: the plan has no step completing `event`, a step up
    /// to it sets state a resume does not derive, the pinned chain is not
    /// this plan's, or its prefix is not the one the steps build.
    ///
    /// # Panics
    ///
    /// As `forged_snapshot::event` and `ForgedEvent::ensure`: the chain is
    /// not fetched or not its pin, or the snapshot is refused.
    pub async fn resume(
        plan: &Plan,
        out: &Path,
        options: Options,
        event: &str,
    ) -> Result<(Self, usize), ForgeFault> {
        let started = std::time::Instant::now();
        let at_step = plan
            .steps
            .iter()
            .position(|step| step.event.as_deref() == Some(event))
            .ok_or_else(|| ForgeFault::Plan(format!("no step completes `{event}`")))?;
        let mut outputs = None;
        let mut joined = None;
        for step in &plan.steps[..=at_step] {
            match &step.action {
                Action::FanOut { outputs: paid } => {
                    outputs = Some(usize::try_from(*paid).expect("a count fits"));
                }
                Action::Ballast { .. } | Action::BallastToDrawnEpoch => {}
                Action::JoinAll { personas, shards } => joined = Some((*personas, shards.clone())),
                other => {
                    return Err(ForgeFault::Plan(format!(
                        "a forging resumes across fan-out, ballast and join-all steps; \
                         {other:?} comes before `{event}`"
                    )))
                }
            }
        }
        let outputs = outputs
            .ok_or_else(|| ForgeFault::Plan(format!("no fan-out step comes before `{event}`")))?;
        let seed = plan
            .seed()
            .map_err(|fault| ForgeFault::Plan(fault.to_string()))?;
        let (rules, capped) = rules_for(plan)?;

        let manifest = hosted::open(&plan.chain)
            .and_then(|fetched| fetched.manifest())
            .map_err(|fault| ForgeFault::Plan(fault.to_string()))?;
        if manifest.seed != plan.seed {
            return Err(ForgeFault::Plan(format!(
                "the hosted {} was forged from seed {}, the plan's is {}",
                plan.chain, manifest.seed, plan.seed
            )));
        }
        let at = forged_snapshot::event(&plan.chain, event);
        if at.rules() != rules {
            return Err(ForgeFault::Plan(format!(
                "the hosted {} runs other rules than the plan",
                plan.chain
            )));
        }
        let record = at.record().to_raw();
        if manifest
            .switches
            .iter()
            .any(|switch| switch.at_record <= record)
        {
            return Err(ForgeFault::Plan(format!(
                "the hosted {} switches branch before `{event}`",
                plan.chain
            )));
        }
        let ensured = at.ensure().await;
        let snapshot_ready = started.elapsed();
        let prefix = at.prefix();
        if u64::try_from(prefix.len()).expect("a length fits") != record + 1 {
            return Err(ForgeFault::Plan(format!(
                "the hosted {}'s records through `{event}` are not each a block extending the tip",
                plan.chain
            )));
        }
        let tip = &prefix.last().expect("genesis at least").block;
        let counter = tip_counter(tip)?;

        let (mut scenario, _genesis) =
            Scenario::open_regtest_mined(&format!("forge-{}", plan.chain), FreeHash, capped).await;
        let spacing = std::num::NonZeroU64::new(plan.block_seconds)
            .ok_or_else(|| ForgeFault::Plan("block_seconds is at least 1".into()))?;
        scenario.space_blocks(spacing);
        scenario
            .adopt_store(
                |path| at.open(ensured.cached(), path),
                Timestamp::from_raw(tip.header.timestamp),
            )
            .await;
        let stored = scenario
            .read_chain(|view, _| {
                shekyl_chain_rules::HeaderView::tip(view)
                    .expect("the tip reads")
                    .expect("the snapshot has a tip")
                    .hash
            })
            .await;
        if stored != tip.hash() {
            return Err(ForgeFault::Plan(
                "the snapshot's tip is not the prefix's".into(),
            ));
        }
        scenario.continue_templates_after(counter);

        std::fs::create_dir_all(out)?;
        let mut corpus = CorpusWriter::create(
            BufWriter::new(File::create(out.join(CORPUS_FILE))?),
            Network::Regtest,
            BlockHeight::ZERO,
        )?;
        let mut ledger = BlocksTxt::new();
        let mut transactions = 0u64;
        for block in &prefix {
            let listed: Vec<Vec<u8>> = block
                .listed
                .iter()
                .map(shekyl_wire::Transaction::serialize)
                .collect();
            let references: Vec<Vec<u8>> = block
                .bundle_references
                .as_ref()
                .map(|section| section.as_slice().to_vec())
                .unwrap_or_default();
            let bodies: Vec<Vec<u8>> = block
                .bundle_bodies
                .iter()
                .map(|body| body.as_bytes().to_vec())
                .collect();
            corpus.append_carrying(&block.block.serialize(), &listed, &references, &bodies)?;
            transactions += u64::try_from(listed.len()).expect("a count fits");
            ledger.push(Line {
                height: ledger.lines().len() as u64,
                branch: Branch::Main,
                id: *block.block.hash().as_bytes(),
            });
        }
        let base = u64::try_from(prefix.len()).expect("a length fits");
        let closed: Vec<ClosedShard> = at
            .closed()
            .into_iter()
            .map(|closed| ClosedShard {
                shard: closed.shard,
                close_height: closed.close_height,
            })
            .collect();
        let events = manifest
            .events
            .into_iter()
            .filter(|named| named.record <= record)
            .collect();
        let first_kept = plan.first_kept_coinbase.unwrap_or(1);
        let mut forge = Self {
            scenario: Some(scenario),
            prefix,
            chain: Vec::new(),
            written: 0,
            corpus,
            ledger,
            branch: Branch::Main,
            alternatives: 0,
            expected: Vec::new(),
            records: base,
            transactions,
            events,
            seeds: Arc::new(Seeds::new(seed, options.swapped)),
            spends: 0,
            claims: 0,
            reserved: first_kept.min(FILL_FROM_COINBASE),
            above_fill: first_kept.max(FILL_FROM_COINBASE),
            last_served: None,
            first_kept,
            reorg_cap: plan.schedule.reorg_cap_blocks,
            record_at: (0..base).map(|record| (record, Branch::Main)).collect(),
            event_at: None,
            last_reorg: None,
            harness_funding: None,
            join_eve: None,
            closed,
            personas: std::collections::BTreeMap::new(),
            rules,
            schedule: capped.settlement(),
            stop: options.stop_at_difference,
            stopped: None,
            built: Vec::new(),
            producer: options.producer,
            ballast: None,
            measured_limit: None,
            controls: std::collections::VecDeque::new(),
            admission: options.admission,
        };
        // The pinned ledger and this one agree through the prefix, or the
        // stop's comparison would start misaligned.
        if let Some(committed) = &forge.stop {
            let ours = forge.ledger.lines();
            if committed.lines().get(..ours.len()) != Some(ours) {
                return Err(ForgeFault::Plan(format!(
                    "the committed ledger is not the hosted {}'s through `{event}`",
                    plan.chain
                )));
            }
        }
        let walked = forge.walk_prefix(outputs)?;
        if let Some((personas, shards)) = joined {
            if walked.len() != usize::try_from(personas).expect("a count fits") {
                return Err(ForgeFault::Plan(format!(
                    "the prefix joins {} personas; the plan joins {personas}",
                    walked.len()
                )));
            }
            let closes: Vec<ClosedShard> = shards
                .iter()
                .map(|id| {
                    forge
                        .closed
                        .iter()
                        .find(|closed| closed.shard.to_raw() == *id)
                        .copied()
                        .ok_or_else(|| ForgeFault::Plan(format!("shard {id} is not closed")))
                })
                .collect::<Result<_, _>>()?;
            let join_epoch = forge
                .schedule
                .epoch_at(walked.first().map_or(BlockHeight::ZERO, |join| join.height));
            for join in walked {
                let persona = Persona::from_master(
                    &forge.seeds.persona_master(join.slot),
                    Network::Regtest,
                    join.slot,
                )
                .with_signing_seed(&forge.seeds.persona_signing(join.slot));
                forge.personas.insert(
                    join.slot,
                    Joined {
                        persona,
                        shards: closes.clone(),
                        join_epoch,
                        backing_key: join.backing_key,
                        fee_key: join.fee_key,
                        join_height: join.height,
                        released: None,
                    },
                );
            }
        } else if !walked.is_empty() {
            return Err(ForgeFault::Plan(format!(
                "the prefix joins {} personas before any join-all step",
                walked.len()
            )));
        }
        eprintln!(
            "forge: resumed at `{event}` (block {}, record {record}): snapshot ready in {:.1} s, \
             state derived in {:.1} s, {} spends, kept coinbases next {} and {}, template \
             counter {counter}",
            forge.tip_height(),
            snapshot_ready.as_secs_f64(),
            started
                .elapsed()
                .saturating_sub(snapshot_ready)
                .as_secs_f64(),
            forge.spends,
            forge.reserved,
            forge.above_fill,
        );
        forge.report("resumed").await;
        Ok((forge, at_step + 1))
    }
}
