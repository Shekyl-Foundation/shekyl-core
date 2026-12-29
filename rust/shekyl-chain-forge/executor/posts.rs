// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a plan's persona is paid and what it spends: its funding, its
//! bond posts and its exit drain, each the shape a wallet sends.
//!
//! The principal funds a persona with one output. Its join spends that
//! output and nothing else, and pays the persona two. From there every
//! transaction of the persona's spends its two coins and pays it two: a
//! claim, a reinstatement. The release pays its two to the slot's exit keys,
//! the outputs the join registered, and the exit drain spends them under
//! those keys to the principal. `shekyl-archival-bond-builder` designates the two
//! coins, for the wallet and for this crate.

use shekyl_archival_retention::{archival_params, bond_floor, HoldingsDescriptor};
use shekyl_chain_ingest::chain_drive::spender_owning_before;
use shekyl_chain_ingest::emission_assembly::{pair_paid_by, PersonaPair};
use shekyl_chain_ingest::priced::{assert_priced, fee_at, SIZING_FEE};
use shekyl_chain_ingest::scenario_archival::{complete_tree, shard_set};
use shekyl_chain_ingest::scenario_shard::{maturity, mine_to};
use shekyl_crypto_pq::archival_p::derive_exit_keys;
use shekyl_harness_spender::{Owner, Persona, PostedBond, Recipient, Sourced};
use shekyl_network::Network;
use shekyl_types::{BlockCount, BlockHeight};
use shekyl_wire::Transaction;

use super::checks::{harness_persona, BODY_FILL_CUSHION, BODY_FILL_POST_WEIGHT};
use super::{Built, BuiltKind, Forge, ForgeFault};

/// The one output a funding paid a persona.
#[derive(Clone, Copy, Debug)]
pub(super) struct PersonaFunding {
    /// Its one-time key.
    pub output_key: [u8; 32],
    /// The block that listed it.
    pub paid_at: BlockHeight,
}

/// A weight neither a join of one spend nor a release reaches: the bound a
/// persona's funding prices its two posts at.
const PERSONA_POST_WEIGHT: u64 = 32 * 1024;

/// What a stake of `holdings` is funded with at `rate`, as a wallet funds
/// one: the bond, the fees of its post and its exit (the wallet's
/// `stake_requirement`), and a cover. A wallet draws the cover inside one
/// market bond (`shekyl_standoff::draw_cover_amount`); a plan takes the
/// middle of that range, which no observer can read: the amount is
/// committed, not shown.
fn funded_amount(holdings: &HoldingsDescriptor, rate: u64) -> Result<u64, ForgeFault> {
    let params = archival_params();
    let fee = posting_fee(PERSONA_POST_WEIGHT, rate)?;
    Ok(bond_floor(holdings, params) + 2 * fee + params.bond_floor_atomic / 2)
}

/// The standard fee of a post of `weight` at `rate`.
fn posting_fee(weight: u64, rate: u64) -> Result<u64, ForgeFault> {
    shekyl_economics::quantized_fee(weight, rate)
        .ok_or_else(|| ForgeFault::Plan(format!("a post of {weight} does not price at {rate}")))
}

/// What a join of `shards` holds; a complete tree when the plan names none.
fn holdings_of(shards: Option<&[u64]>) -> HoldingsDescriptor {
    shards.map_or_else(complete_tree, |ids| shard_set(ids.to_vec()))
}

impl Forge {
    /// [`Action::Fund`].
    ///
    /// [`Action::Fund`]: shekyl_chain_forge::Action::Fund
    pub(super) async fn fund(
        &mut self,
        slot: u32,
        shards: Option<&[u64]>,
    ) -> Result<(), ForgeFault> {
        if self.funded.contains_key(&slot) || self.personas.contains_key(&slot) {
            return Err(ForgeFault::Plan(format!(
                "persona {slot} is funded once: its join spends that output"
            )));
        }
        let persona =
            Persona::from_master(&self.seeds.persona_master(slot), Network::Regtest, slot);
        let rate = self.scenario().connecting_default_rate().await;
        let amount = funded_amount(&holdings_of(shards), rate)?;
        let funding = self.pay_persona(&persona, amount).await?;
        self.funded.insert(slot, funding);
        Ok(())
    }

    /// [`Action::FundHarness`].
    ///
    /// [`Action::FundHarness`]: shekyl_chain_forge::Action::FundHarness
    pub(super) async fn fund_harness(&mut self) -> Result<(), ForgeFault> {
        if self.harness_funding.is_some() {
            return Err(ForgeFault::Plan(
                "the harness persona is funded once: its post spends that output".into(),
            ));
        }
        // The walks that start from this chain post a complete tree's bond
        // at a later block's rate: twice this block's price of the post.
        let rate = self.scenario().connecting_default_rate().await;
        let fee = posting_fee(BODY_FILL_POST_WEIGHT, rate)?;
        let amount = archival_params().tree_bond_atomic + BODY_FILL_CUSHION + 2 * fee;
        self.harness_funding = Some(self.pay_persona(&harness_persona(), amount).await?);
        Ok(())
    }

    /// The next block lists a kept coinbase's spend that pays `persona` one
    /// output of `amount` and the rest back to the miner.
    async fn pay_persona(
        &mut self,
        persona: &Persona,
        amount: u64,
    ) -> Result<PersonaFunding, ForgeFault> {
        let connecting = self.connecting();
        let coinbase = self.reserve(connecting)?;
        let spend = self.next_spend();
        let seeds = self.seeds.spend(spend);
        let rate = self.scenario().connecting_default_rate().await;
        let spender = self.spender();
        let wallet = self.scenario().wallet();
        let recipient = Recipient::persona(persona.keys());
        let (sized, _) = spender
            .spend_coinbase_funding(wallet, coinbase, connecting, SIZING_FEE, &recipient, amount);
        let (body, output_key) = spender.drawing(seeds).spend_coinbase_funding(
            wallet,
            coinbase,
            connecting,
            fee_at(&sized, rate),
            &recipient,
            amount,
        );
        assert_priced(&body, &sized, rate);
        self.list(body, BuiltKind::Funding { coinbase }, "the funding")
            .await;
        Ok(PersonaFunding {
            output_key,
            paid_at: connecting,
        })
    }

    /// The outputs `keys`, paid to `owner` at `paid_at`, sourced for the
    /// next block, once for each of `N` builds.
    fn persona_coins<const N: usize>(
        &mut self,
        owner: &Owner<'_>,
        keys: &[[u8; 32]],
        paid_at: BlockHeight,
    ) -> Result<(shekyl_harness_spender::Spender, [Vec<Sourced>; N]), ForgeFault> {
        let connecting = self.connecting();
        let spendable = paid_at + BlockCount::from_raw(maturity());
        if connecting < spendable {
            return Err(ForgeFault::Plan(format!(
                "coins paid at {paid_at} are not spendable at {connecting}: mine to {spendable} \
                 first"
            )));
        }
        let network = self.scenario().network_id();
        let spender = spender_owning_before(network, self.whole_chain(), paid_at, keys)
            .anchored_as_a_wallet();
        let sourced = std::array::from_fn(|_| {
            keys.iter()
                .map(|key| spender.owned_input(owner, *key, connecting))
                .collect()
        });
        Ok((spender, sourced))
    }

    /// Persona `slot`'s post that `make` builds, in the next block: its
    /// spends are `keys`, the persona's own coins paid at `paid_at`, and it
    /// pays the persona two.
    pub(super) async fn persona_post(
        &mut self,
        slot: u32,
        persona: &Persona,
        (keys, paid_at): (&[[u8; 32]], BlockHeight),
        kind: BuiltKind,
        make: impl for<'p> Fn(&'p Persona) -> PostedBond<'p>,
    ) -> Result<PersonaPair, ForgeFault> {
        let connecting = self.connecting();
        let (spender, [to_size, to_list]) =
            self.persona_coins(&Owner::persona(persona.keys()), keys, paid_at)?;
        let spend = self.next_spend();
        let seeds = self.seeds.spend(spend);
        let rate = self.scenario().connecting_default_rate().await;
        let recipient = Recipient::persona(persona.keys());
        // The sizing post is signed from the OS's randomness, by the same
        // persona's keys (`crate::priced`'s reason).
        let sizing = Persona::from_master(&self.seeds.persona_master(slot), Network::Regtest, slot);
        let sized = spender.spend_owned_posting(
            to_size,
            connecting,
            SIZING_FEE,
            &make(&sizing),
            &recipient,
        );
        let body = spender.drawing(seeds).spend_owned_posting(
            to_list,
            connecting,
            fee_at(&sized, rate),
            &make(persona),
            &recipient,
        );
        assert_priced(&body, &sized, rate);
        let pair = pair_paid_by(&body);
        self.list(body, kind, &format!("persona {slot}'s post"))
            .await;
        Ok(pair)
    }

    /// A joined persona's post that `make` builds, spending its pair; the
    /// two outputs it pays are the pair from there on.
    async fn post(
        &mut self,
        slot: u32,
        make: impl for<'p> Fn(&'p Persona) -> PostedBond<'p>,
    ) -> Result<(), ForgeFault> {
        let joined = self.joined(slot)?;
        let (pair, paid_at) = (joined.pair, joined.paid_at);
        let persona =
            Persona::from_master(&self.seeds.persona_master(slot), Network::Regtest, slot)
                .with_signing_seed(&self.seeds.persona_signing(slot));
        let listed = self.connecting();
        let paid = self
            .persona_post(
                slot,
                &persona,
                (&pair.into_spends(), paid_at),
                BuiltKind::Post { slot },
                make,
            )
            .await?;
        let joined = self.personas.get_mut(&slot).expect("checked");
        joined.pair = paid;
        joined.paid_at = listed;
        Ok(())
    }

    /// [`Action::Reinstate`].
    ///
    /// [`Action::Reinstate`]: shekyl_chain_forge::Action::Reinstate
    pub(super) async fn reinstate(&mut self, slot: u32) -> Result<(), ForgeFault> {
        let id = self.joined(slot)?.persona.id();
        let record = self.bond_record(id).await;
        self.post(slot, |persona| persona.reinstate(&record)).await
    }

    /// [`Action::Release`].
    ///
    /// [`Action::Release`]: shekyl_chain_forge::Action::Release
    pub(super) async fn release(&mut self, slot: u32) -> Result<(), ForgeFault> {
        let last = self
            .last_served
            .ok_or_else(|| ForgeFault::Plan("a release follows a served epoch".into()))?;
        let opens = BlockHeight::from_raw(
            self.schedule
                .open_height(last.to_raw() + archival_params().release_cooldown_epochs),
        );
        self.mine_written(opens).await?;
        if self.stopped.is_some() {
            return Ok(());
        }
        let id = self.joined(slot)?.persona.id();
        let bonded = self.bond_record(id).await.bonded_total.to_raw();
        let listed = self.connecting();
        self.post(slot, |persona| persona.release(bonded)).await?;
        self.personas.get_mut(&slot).expect("checked").released = Some(listed);
        Ok(())
    }

    /// [`Action::ExitDrain`].
    ///
    /// [`Action::ExitDrain`]: shekyl_chain_forge::Action::ExitDrain
    pub(super) async fn exit_drain(&mut self, slot: u32) -> Result<(), ForgeFault> {
        let joined = self.joined(slot)?;
        if joined.released.is_none() {
            return Err(ForgeFault::Plan(format!("persona {slot} has not released")));
        }
        let (pair, paid_at) = (joined.pair, joined.paid_at);
        self.mine_written(paid_at + BlockCount::from_raw(maturity()))
            .await?;
        if self.stopped.is_some() {
            return Ok(());
        }
        // The release paid the pair to the slot's exit keys (CEN-J38), so
        // they, not the persona's own keys, spend it.
        let exit = derive_exit_keys(&self.seeds.persona_master(slot), Network::Regtest, slot)
            .expect("a master seed derives the slot's exit keys");
        let keys = pair.into_spends();
        let connecting = self.connecting();
        let (spender, [to_size, to_list]) =
            self.persona_coins(&Owner::exit(&exit), &keys, paid_at)?;
        let spend = self.next_spend();
        let seeds = self.seeds.spend(spend);
        let rate = self.scenario().connecting_default_rate().await;
        let principal = self.scenario().wallet().recipient();
        let sized = spender.spend_owned(to_size, connecting, SIZING_FEE, principal);
        let body = spender.drawing(seeds).spend_owned(
            to_list,
            connecting,
            fee_at(&sized, rate),
            principal,
        );
        assert_priced(&body, &sized, rate);
        self.list(
            body,
            BuiltKind::OwnedMany {
                output_keys: keys.to_vec(),
            },
            "the exit drain",
        )
        .await;
        Ok(())
    }

    /// Persona `slot`, which must have joined.
    pub(super) fn joined(&self, slot: u32) -> Result<&super::Joined, ForgeFault> {
        self.personas
            .get(&slot)
            .ok_or_else(|| ForgeFault::Plan(format!("persona {slot} has not joined")))
    }

    /// Mine empty blocks until the next connects at `to`, and write them.
    async fn mine_written(&mut self, to: BlockHeight) -> Result<(), ForgeFault> {
        let mut chain = std::mem::take(&mut self.chain);
        mine_to(self.scenario.as_mut().expect("home"), &mut chain, to).await;
        self.chain = chain;
        self.write_new()?;
        Ok(())
    }

    /// The next block lists `body`, and nothing else.
    async fn list(&mut self, body: Transaction, kind: BuiltKind, what: &str) {
        self.built.push(Built {
            body: body.clone(),
            connecting: self.connecting(),
            kind,
        });
        let block = self
            .scenario()
            .mine_admitted(vec![body])
            .await
            .unwrap_or_else(|fault| panic!("{what} connects: {fault}"));
        self.chain.push(block);
    }
}
