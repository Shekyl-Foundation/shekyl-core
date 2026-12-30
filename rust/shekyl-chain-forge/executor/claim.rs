// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Construct an emission claim from the stored facts on the branch the forge is extending.

use shekyl_archival_retention::{
    persona_served_work, PersonaEpochView, SettlementSchedule, ShardWorkEntry, WorkEpochClaim,
};
use shekyl_chain_ingest::chain_drive::{
    priced_emission_claim, spender_owning_before, EmissionClaimParts,
};
use shekyl_chain_ingest::emission_assembly::{pair_paid_by, ClaimTerms};
use shekyl_chain_ingest::scenario_archival::shard_set;
use shekyl_chain_ingest::scenario_shard::mine_to;
use shekyl_chain_rules::{persona_epoch_views, EpochFloor};
use shekyl_chain_store::store::SnapshotView;
use shekyl_harness_spender::Owner;
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch};

use super::{Built, BuiltKind, Forge, ForgeFault};

fn terms(
    view: &PersonaEpochView,
    schedule: SettlementSchedule,
    held: Vec<u64>,
) -> Result<ClaimTerms, ForgeFault> {
    let work = persona_served_work(&view.work_inputs(schedule));
    let reward = view
        .reward_for(work.work_milli)
        .map_err(|fault| ForgeFault::Plan(format!("epoch {}: {fault}", view.epoch)))?
        .to_raw();
    if reward == 0 {
        return Err(ForgeFault::Plan(format!(
            "epoch {} has no payable reward",
            view.epoch
        )));
    }
    let shard_entries = view
        .shards
        .iter()
        .zip(work.shard_micro)
        .map(|(served, micro)| {
            Ok(ShardWorkEntry {
                shard_id: served.shard.to_raw(),
                serve_credit_bit: true,
                scarcity_micro: u32::try_from(micro).map_err(|_| {
                    ForgeFault::Plan(format!(
                        "shard {} work exceeds the claim wire",
                        served.shard
                    ))
                })?,
            })
        })
        .collect::<Result<_, ForgeFault>>()?;
    let epoch = view.epoch.to_raw();
    Ok(ClaimTerms {
        holdings: shard_set(held),
        settlement_epochs: vec![epoch],
        work_claim: vec![WorkEpochClaim {
            epoch,
            shard_entries,
        }],
        reward_amount_plain: vec![reward],
    })
}

/// Persona `slot` claims the epoch it served, in the block after that
/// epoch's slash pass (S4).
///
/// # Errors
///
/// [`ForgeFault`] when `slot` has not joined.
pub(super) async fn step(forge: &mut Forge, slot: u32) -> Result<(), ForgeFault> {
    let (served, held, persona_id, pair, paid_at) = {
        let joined = forge
            .personas
            .get(&slot)
            .ok_or_else(|| ForgeFault::Plan(format!("persona {slot} has not joined")))?;
        (
            SettlementEpoch::from_raw(joined.join_epoch.to_raw() + 1),
            joined.shards.clone(),
            joined.persona.id(),
            joined.pair,
            joined.paid_at,
        )
    };
    let at_pass = BlockHeight::from_raw(forge.schedule.slash_deadline_height(served.to_raw()));
    let connecting = at_pass + BlockCount::ONE;
    let mut chain = std::mem::take(&mut forge.chain);
    mine_to(
        forge.scenario.as_mut().expect("home"),
        &mut chain,
        connecting,
    )
    .await;
    forge.chain = chain;
    forge.write_new()?;
    if forge.stopped.is_some() {
        return Ok(());
    }
    let rules = forge.rules().in_force(connecting);
    let floor = EpochFloor::under(connecting, forge.schedule);
    let epoch = forge
        .scenario()
        .with_store(move |store, _| {
            let snap = store
                .begin_read()
                .map_err(|fault| ForgeFault::Plan(fault.to_string()))?;
            let view = SnapshotView::new(&snap);
            let mut epochs = persona_epoch_views(
                &view,
                &rules,
                &persona_id,
                &std::collections::BTreeSet::from([served]),
                floor,
            )
            .map_err(|fault| ForgeFault::Plan(format!("claim view: {fault:?}")))?;
            epochs.pop().ok_or_else(|| {
                ForgeFault::Plan(format!(
                    "persona {persona_id} has no member row at epoch {served}"
                ))
            })
        })
        .await?;
    let terms = terms(
        &epoch,
        forge.schedule,
        held.iter().map(|closed| closed.shard.to_raw()).collect(),
    )?;

    let network = forge.scenario().network_id();
    let spender = spender_owning_before(network, forge.whole_chain(), paid_at, &pair.into_spends())
        .anchored_as_a_wallet();
    let index = forge.claims;
    forge.claims += 1;
    let spend = forge.next_spend();
    let seeds = forge.seeds.claim(index, spend);
    let tx_key = forge.seeds.claim_tx_key(index);
    let persona = &forge.personas[&slot].persona;
    let owner = Owner::persona(persona.keys());
    let claim = priced_emission_claim(
        forge.scenario.as_mut().expect("home"),
        EmissionClaimParts {
            spender: &spender,
            owner: &owner,
            keys: persona.keys(),
            backing_key: pair.backing,
            other_key: pair.other,
            terms,
            connecting,
            tx_key,
            seeds: Some(&seeds),
        },
    )
    .await;
    forge.built.push(Built {
        body: claim.clone(),
        connecting,
        kind: BuiltKind::Claim {
            slot,
            paid_at,
            pair,
        },
    });
    // The claim's two outputs are the persona's pair from here on.
    let joined = forge.personas.get_mut(&slot).expect("checked");
    joined.pair = pair_paid_by(&claim);
    joined.paid_at = connecting;
    let block = forge
        .scenario()
        .mine_admitted(vec![claim])
        .await
        .unwrap_or_else(|fault| panic!("the claim connects: {fault}"));
    assert_eq!(block.height, connecting);
    forge.chain.push(block);
    Ok(())
}
