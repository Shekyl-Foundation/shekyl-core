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

use shekyl_chain_forge::{
    hosted, sha256_hex, Action, BlocksTxt, Branch, EpochBlocks, Line, Manifest, Plan,
};
use shekyl_chain_ingest::forged_snapshot;
use shekyl_chain_ingest::scenario::{FreeHash, Scenario};
use shekyl_chain_ingest::scenario_shard::ClosedShard;
use shekyl_corpus::CorpusWriter;
use shekyl_crypto_pq::held_key_image::HeldKeyImage;
use shekyl_harness_spender::{MinedBlock, MinerWallet, Owner, Persona, Spender};
use shekyl_wire::Transaction;

use super::ballast::Ballast;
use shekyl_network::Network;
use shekyl_types::{BlockHeight, Timestamp};
use shekyl_wire::tx_extra::{TxExtraField, CONFORMING_DRAW_COMMITMENT};

use super::seeds::Seeds;
use super::{rules_for, Forge, ForgeFault, Joined, Options, CORPUS_FILE};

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

/// The plan the hosted chain names, read from the repository and held to
/// the manifest's hash of it.
fn pinned_plan(manifest: &Manifest) -> Result<Plan, ForgeFault> {
    let path = plan_path(&manifest.plan.path)?;
    let bytes = std::fs::read(&path).map_err(|fault| {
        ForgeFault::Plan(format!("the hosted plan {}: {fault}", manifest.plan.path))
    })?;
    let hash = sha256_hex(&bytes);
    if hash != manifest.plan.sha256 {
        return Err(ForgeFault::Plan(format!(
            "the plan at {} hashes to {hash}; the hosted chain was forged from {}",
            manifest.plan.path, manifest.plan.sha256
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        ForgeFault::Plan(format!(
            "the hosted plan {} is not utf-8",
            manifest.plan.path
        ))
    })?;
    Plan::parse(&text).map_err(|fault| ForgeFault::Plan(fault.to_string()))
}

/// `path` as a file under the repository root. A path that leaves the
/// repository is refused: the manifest names a plan in this tree.
fn plan_path(path: &str) -> Result<std::path::PathBuf, ForgeFault> {
    let leaves =
        path.starts_with('/') || path.split('/').any(|part| part.is_empty() || part == "..");
    if leaves {
        return Err(ForgeFault::Plan(format!(
            "the hosted plan path `{path}` is not a repository path"
        )));
    }
    Ok(std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path))
}

/// The manifest's schedule is the pinned plan's. A manifest that records
/// another spacing or difficulty is not the chain that plan forged.
fn hosted_schedule(
    schedule: &shekyl_chain_forge::ScheduleRecord,
    pinned: &Plan,
) -> Result<(), ForgeFault> {
    let epoch_ok = match pinned.schedule.settlement_epoch_blocks {
        EpochBlocks::Blocks(blocks) => blocks == schedule.settlement_epoch_blocks,
        // The derived length is held by the rules comparison.
        EpochBlocks::Settled => true,
    };
    if epoch_ok
        && schedule.reorg_cap_blocks == pinned.schedule.reorg_cap_blocks
        && schedule.fixed_difficulty == Some(pinned.fixed_difficulty)
        && schedule.block_seconds == pinned.block_seconds
    {
        Ok(())
    } else {
        Err(ForgeFault::Plan(
            "the hosted manifest's schedule is not the plan it names".into(),
        ))
    }
}

/// `plan` keeps `pinned`'s prefix: the header, and every step through
/// `event`. Steps after `event` may differ. That is the resumed attempt.
fn prefix_agrees(pinned: &Plan, plan: &Plan, event: &str) -> Result<(), ForgeFault> {
    let differ = |what: &str| {
        ForgeFault::Plan(format!(
            "the plan's {what} differs from the hosted chain's; a resumed forging keeps the \
             prefix and may change only the steps after `{event}`"
        ))
    };
    if plan.chain != pinned.chain {
        return Err(differ("chain"));
    }
    if plan.seed != pinned.seed {
        return Err(differ("seed"));
    }
    if plan.network != pinned.network {
        return Err(differ("network"));
    }
    if plan.fixed_difficulty != pinned.fixed_difficulty {
        return Err(differ("fixed difficulty"));
    }
    if plan.schedule != pinned.schedule {
        return Err(differ("schedule"));
    }
    if plan.block_seconds != pinned.block_seconds {
        return Err(differ("block spacing"));
    }
    if plan.first_kept_coinbase != pinned.first_kept_coinbase {
        return Err(differ("first kept coinbase"));
    }
    let pinned_at = pinned
        .steps
        .iter()
        .position(|step| step.event.as_deref() == Some(event))
        .ok_or_else(|| {
            ForgeFault::Plan(format!("the hosted plan has no step completing `{event}`"))
        })?;
    let ours = plan
        .steps
        .iter()
        .position(|step| step.event.as_deref() == Some(event))
        .ok_or_else(|| ForgeFault::Plan(format!("no step completes `{event}`")))?;
    if plan.steps[..=ours] != pinned.steps[..=pinned_at] {
        return Err(differ("steps through the checkpoint"));
    }
    Ok(())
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
        let pinned = pinned_plan(&manifest)?;
        hosted_schedule(&manifest.schedule, &pinned)?;
        prefix_agrees(&pinned, plan, event)?;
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
        let Options {
            swapped,
            stop_at_difference,
            producer,
            admission,
            ..
        } = options;
        let mut forge = Self::start(
            super::Started {
                scenario,
                prefix,
                chain: Vec::new(),
                corpus,
                ledger,
                records: base,
                transactions,
                events,
                seeds: Arc::new(Seeds::new(seed, swapped)),
                first_kept: plan.first_kept_coinbase.unwrap_or(1),
                reorg_cap: plan.schedule.reorg_cap_blocks,
                record_at: (0..base).map(|record| (record, Branch::Main)).collect(),
                closed,
                rules,
                schedule: capped.settlement(),
            },
            stop_at_difference,
            producer,
            admission,
        );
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

/// A join a resumed forging's prefix carries: the persona's slot, the block
/// that listed it, and the two outputs it paid the persona.
pub(super) struct WalkedJoin {
    pub(super) slot: u32,
    pub(super) height: BlockHeight,
    pub(super) backing_key: [u8; 32],
    pub(super) fee_key: [u8; 32],
}

/// One listed transaction of a prefix block, as the walk reads it.
enum Read<'a> {
    /// A spend of the kept coinbase at this height.
    Coinbase(u64, &'a Transaction),
    /// A spend of a watched output, by its key image.
    Owned([u8; 32], &'a Transaction),
}

impl Forge {
    /// Rebuild the ballast and the joins from a resumed forging's prefix
    /// (`CHAIN_FORGE.md` `CF-7`), each ballast spend paying `outputs`: the
    /// state a forging from genesis held at the checkpoint, derived from
    /// the chain the way the steps built it.
    ///
    /// Each block's spends are read by their inputs' key images. A spend of
    /// a kept coinbase takes the next one [`Forge::reserve`] hands out, as
    /// the step that built it did; one that pays the miner is a fan-out
    /// spend, every output watched, and one that pays a persona is a join,
    /// the slots in coinbase order. A spend of a watched output takes the
    /// oldest, as [`Ballast::take`] does, and its change, the one output
    /// above an atomic unit, is watched in the order the spends took the
    /// pool, not the block's listing order. Every listed body took one
    /// [`Forge::next_spend`]. The spender owns each block's new outputs
    /// before it scans the block, as a forging's does.
    pub(super) fn walk_prefix(&mut self, outputs: usize) -> Result<Vec<WalkedJoin>, ForgeFault> {
        let prefix = std::mem::take(&mut self.prefix);
        let walked = self.walk(&prefix, outputs);
        self.prefix = prefix;
        walked
    }

    fn walk(
        &mut self,
        prefix: &[super::PrefixBlock],
        outputs: usize,
    ) -> Result<Vec<WalkedJoin>, ForgeFault> {
        let network = self.scenario().network_id();
        let wallet = MinerWallet::harness_regtest();
        let owner = Owner::miner(wallet);
        let spender = Spender::on::<shekyl_harness_spender::Linked<'_>>(network, &[]);
        let mut ballast = Ballast::started(outputs, spender);
        let mut kept: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();
        let mut joins: Vec<WalkedJoin> = Vec::new();
        for block in prefix {
            let linked = shekyl_harness_spender::Linked::new(&block.block, &block.listed);
            let h = MinedBlock::height(&linked);
            let read: Vec<Read<'_>> = block
                .listed
                .iter()
                .map(|tx| {
                    let images: Vec<[u8; 32]> = tx
                        .prefix
                        .inputs
                        .iter()
                        .filter_map(|input| match input {
                            shekyl_wire::Input::ToKey { key_image, .. } => Some(*key_image),
                            _ => None,
                        })
                        .collect();
                    match images.as_slice() {
                        [image] => Ok(kept
                            .get(image)
                            .map_or(Read::Owned(*image, tx), |&coinbase| {
                                Read::Coinbase(coinbase, tx)
                            })),
                        _ => Err(ForgeFault::Plan(format!(
                            "block {h} lists a spend of {} inputs; the resumed steps build one",
                            images.len()
                        ))),
                    }
                })
                .collect::<Result<_, _>>()?;
            let mut coinbases: Vec<(u64, &Transaction)> = read
                .iter()
                .filter_map(|read| match read {
                    Read::Coinbase(coinbase, tx) => Some((*coinbase, *tx)),
                    Read::Owned(..) => None,
                })
                .collect();
            coinbases.sort_by_key(|(coinbase, _)| *coinbase);
            for (coinbase, tx) in coinbases {
                let reserved = self.reserve(h)?;
                if reserved.to_raw() != coinbase {
                    return Err(ForgeFault::Plan(format!(
                        "block {h} spends coinbase {coinbase}; the next kept is {reserved}"
                    )));
                }
                if Spender::scan_owned(&owner, tx, 0).is_some() {
                    ballast.watch(tx, h);
                } else {
                    let [backing, fee] = tx.prefix.outputs.as_slice() else {
                        return Err(ForgeFault::Plan(format!(
                            "block {h}'s join pays {} outputs; a compact join pays its backing \
                             and its fee",
                            tx.prefix.outputs.len()
                        )));
                    };
                    let slot = u32::try_from(joins.len()).expect("a slot fits");
                    joins.push(WalkedJoin {
                        slot,
                        height: h,
                        backing_key: backing.key,
                        fee_key: fee.key,
                    });
                }
            }
            let owned: Vec<([u8; 32], &Transaction)> = read
                .iter()
                .filter_map(|read| match read {
                    Read::Owned(image, tx) => Some((*image, *tx)),
                    Read::Coinbase(..) => None,
                })
                .collect();
            if !owned.is_empty() {
                let taken = ballast.take(owned.len(), h)?;
                let front: Vec<[u8; 32]> = taken
                    .iter()
                    .map(|watched| {
                        *ballast
                            .spender
                            .owned_key_image(&owner, watched.key)
                            .as_bytes()
                    })
                    .collect();
                let mut by_place: Vec<(usize, &Transaction)> = owned
                    .iter()
                    .map(|(image, tx)| {
                        front
                            .iter()
                            .position(|taken| taken == image)
                            .map(|place| (place, *tx))
                            .ok_or_else(|| {
                                ForgeFault::Plan(format!(
                                    "block {h} spends an output that is not among the {} oldest \
                                     watched",
                                    owned.len()
                                ))
                            })
                    })
                    .collect::<Result<_, _>>()?;
                by_place.sort_by_key(|(place, _)| *place);
                for (_, tx) in by_place {
                    let change = Spender::outputs_above_share(&owner, tx);
                    let [change] = change.as_slice() else {
                        return Err(ForgeFault::Plan(format!(
                            "a ballast spend of block {h} pays {} outputs above the change share; \
                             it pays its change in one",
                            change.len()
                        )));
                    };
                    ballast.watch_change(*change, h);
                }
            }
            for _ in &block.listed {
                self.next_spend();
            }
            ballast.spender.push(&linked);
            if let Ok(HeldKeyImage::Held(image)) = ballast.spender.coinbase_key_image(wallet, h) {
                kept.insert(*image.as_bytes(), h.to_raw());
            }
        }
        self.ballast = Some(ballast);
        Ok(joins)
    }
}

#[cfg(test)]
mod tests {
    use shekyl_chain_forge::{Action, EpochBlocks, Plan, Schedule, ScheduleRecord, Step};

    use super::{hosted_schedule, plan_path, prefix_agrees};

    fn plan(block_seconds: u64, outputs: u32, after: u64) -> Plan {
        Plan {
            chain: "chain-m".into(),
            seed: "ab".repeat(32),
            network: "regtest".into(),
            fixed_difficulty: 1,
            schedule: Schedule {
                settlement_epoch_blocks: EpochBlocks::Blocks(200),
                reorg_cap_blocks: 10,
            },
            block_seconds,
            first_kept_coinbase: None,
            steps: vec![
                Step {
                    event: None,
                    action: Action::FanOut { outputs },
                },
                Step {
                    event: Some("drawn-epoch-eve".into()),
                    action: Action::BallastToDrawnEpoch,
                },
                Step {
                    event: None,
                    action: Action::Mine { blocks: after },
                },
            ],
        }
    }

    /// The prefix is the header and the steps through the checkpoint. A
    /// step after it may change. The spacing may not: it is already in
    /// every block of the prefix.
    #[test]
    fn a_resumed_plan_keeps_the_prefix_and_may_change_what_follows() {
        let pinned = plan(1, 16, 4);
        assert!(prefix_agrees(&pinned, &plan(1, 16, 200), "drawn-epoch-eve").is_ok());
        let spacing = prefix_agrees(&pinned, &plan(2, 16, 4), "drawn-epoch-eve")
            .expect_err("the spacing is the prefix");
        assert!(spacing.to_string().contains("block spacing"), "{spacing}");
        let fan = prefix_agrees(&pinned, &plan(1, 8, 4), "drawn-epoch-eve")
            .expect_err("the fan-out is the prefix");
        assert!(
            fan.to_string().contains("steps through the checkpoint"),
            "{fan}"
        );
    }

    #[test]
    fn the_manifest_schedule_is_the_plan_it_names() {
        let pinned = plan(1, 16, 4);
        let schedule = ScheduleRecord {
            settlement_epoch_blocks: 200,
            reorg_cap_blocks: 10,
            fixed_difficulty: Some(1),
            block_seconds: 1,
        };
        assert!(hosted_schedule(&schedule, &pinned).is_ok());
        let mut other = schedule;
        other.block_seconds = 2;
        assert!(hosted_schedule(&other, &pinned).is_err());
    }

    #[test]
    fn a_hosted_plan_path_stays_in_the_repository() {
        assert!(plan_path("rust/shekyl-chain-forge/plans/chain-m.toml").is_ok());
        assert!(plan_path("../chain-m.toml").is_err());
        assert!(plan_path("/tmp/chain-m.toml").is_err());
        assert!(plan_path("rust//plans/chain-m.toml").is_err());
    }
}
