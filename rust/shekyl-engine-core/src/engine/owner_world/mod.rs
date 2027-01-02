// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the stake lifecycle's owner reaches outside the stake engine
//! (`STAKE_LIFECYCLE.md` `SLO-6`).
//!
//! The owner never waits on another owner in a handler (`OW-R4`). An effect
//! that reads or acts on the world runs in a task, and its answer comes back
//! to the owner as an event. This module is that work, one file a kind:
//!
//! - [`reference`](mod@reference): the block a proof round is anchored to (`D4`);
//! - [`claim`]: a claim round (`C8`, `R1`);
//! - [`drain`]: a drain round (`C10`, `R1`);
//! - [`engine`]: the wallet engine's world, over which the stake engine
//!   hosts the owner;
//! - [`fates`]: the fates of plans' funding sends (`D3`);
//! - [`ledger`]: the ledger owner's answer to a park (`D1`, `D2`);
//! - [`post`]: a post's round, at its due or re-signed (`P3`, `P6`);
//! - [`release`]: a release round (`C9`, `R1`);
//! - [`submit`]: a saved record's submit, and the node's answer (`N1` to
//!   `N5`).

pub(crate) mod claim;
pub(crate) mod drain;
pub(crate) mod engine;
pub(crate) mod fates;
pub(crate) mod ledger;
pub(crate) mod post;
pub(crate) mod reference;
pub(crate) mod release;
pub(crate) mod submit;

use std::collections::BTreeMap;
use std::sync::Arc;

use kameo::actor::ActorRef;
use shekyl_engine_file::Durability;
use shekyl_engine_state::pending_post_block::PlannedPosture;
use shekyl_engine_state::PendingPostBlock;
use shekyl_operator_alarm::OperatorAlarms;
use shekyl_types::{BlockHeight, GlobalOutputIndex, PCanonicalId, PSlot, TxHash};

use self::claim::ClaimRound;
use self::reference::{NoReference, ReferenceRule};
use self::release::ReleaseRound;
use super::bond_funding_send::FundingNotFollowed;
use super::drain_orchestrator::DrainCoins;
use super::ledger_owner::LedgerStopped;
use super::pending::PendingTx;
use super::stake_engine::StakeEngine;
use super::stake_lifecycle::{
    FundingFateSeen, LedgerAsk, NodeAnswer, ProofResult, ReferenceBlock, SaveReport, SaveSeq,
};
use super::stake_services::{Boxed, FundingSent, StakeServices};

/// How a funding's send has its plan follow a re-anchored id: a confirmed
/// save of the plan under it, or why not (`F4`).
pub(crate) type Follow =
    Box<dyn FnMut(TxHash) -> Boxed<'static, Result<(), FundingNotFollowed>> + Send>;

/// What the owner reaches outside the stake engine: the object-safe face
/// the actor holds, because the actor carries none of the engine's type
/// parameters. Each call runs in a task the owner spawns, and its answer
/// comes back to the owner as an event; none asks the stake engine
/// anything but the claim round, which asks it from that task (`OW-R4`).
pub(crate) trait OwnerWorld: Send + Sync + 'static {
    /// The parts the open stake's gather and funding use. A built funding
    /// holds them, to release its inputs if it is dropped unsent.
    fn services(&self) -> Arc<dyn StakeServices>;

    /// Send `funding` under `funding_tx`, the id its plan names (`F3`).
    /// `follow` moves the plan to a re-anchored id with a confirmed save
    /// before the funding leaves under it (`F4`). What was not sent is
    /// released.
    fn send_funding<'a>(
        &'a self,
        funding: &'a PendingTx,
        funding_tx: TxHash,
        follow: Follow,
    ) -> Boxed<'a, FundingSent>;

    /// The operator's alarm board: the claims-behind alarm.
    fn alarms(&self) -> &OperatorAlarms;

    /// Write `record`, the owner's sealed state, as save `seq` (`S1`,
    /// `S2`).
    fn save(&self, seq: SaveSeq, record: Box<PendingPostBlock>) -> Boxed<'_, SaveReport>;

    /// The reference block `rule` names now (`D4`).
    fn reference(&self, rule: ReferenceRule) -> Boxed<'_, Result<ReferenceBlock, NoReference>>;

    /// The claim round of the persona at `slot` over `reserved`, at
    /// `reference` (`C8`, `R1`). `stake` builds and signs the claim.
    fn claim_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        reserved: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ClaimRound>;

    /// The drain round of the persona at `slot`, spending `coins` from
    /// `reserved`, at `reference` (`C10`, `R1`). `stake` signs the drain.
    fn drain_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        coins: DrainCoins,
        reserved: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ProofResult>;

    /// The release round of the stopped persona at `slot`, whose claims
    /// were read in `claims_read_in`, over `reserved`, at `reference`
    /// (`C9`, `R1`). `stake` builds and signs the exit.
    fn release_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        claims_read_in: u64,
        reserved: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ReleaseRound>;

    /// The post round of the persona at `slot` over its set `posture` and
    /// its own funding `own`, at `reference`: a post at its due (`P3`) or
    /// re-signed (`P6`). `stake` proves and signs the post.
    fn post_round(
        &self,
        stake: ActorRef<StakeEngine>,
        slot: PSlot,
        persona: PCanonicalId,
        posture: PlannedPosture,
        own: Vec<GlobalOutputIndex>,
        reference: ReferenceBlock,
    ) -> Boxed<'_, ProofResult>;

    /// Whether the onion of the persona at `slot` is confirmed reachable
    /// now (`SINGLE_STAKE_ENTRY.md` SV-Q4). A post's send asks it after its
    /// delay and immediately before the submit: the tick that selected the
    /// post read the onion at an earlier moment.
    fn onion_confirmed(&self, slot: PSlot) -> bool;

    /// Submit `persona`'s saved record, whose save was `durability`
    /// (`N1` to `N5`).
    fn submit(
        &self,
        persona: PCanonicalId,
        tx_bytes: Vec<u8>,
        durability: Durability,
    ) -> Boxed<'_, NodeAnswer>;

    /// The fates of these plans' funding sends, by slot (`D3`).
    fn fates(
        &self,
        sends: Vec<(PSlot, TxHash)>,
    ) -> Boxed<'_, Result<BTreeMap<PSlot, FundingFateSeen>, LedgerStopped>>;

    /// Offer the saved funding send `tx` to the node again, once this
    /// session (`SINGLE_STAKE_ENTRY.md` SV-Q2, W2). A refusal is logged.
    fn resend_funding(&self, tx: TxHash) -> Boxed<'_, ()>;

    /// Ask the ledger owner to save `ask` for the persona at `slot` (`D1`,
    /// `D2`).
    fn ledger(&self, slot: PSlot, ask: LedgerAsk) -> Boxed<'_, bool>;

    /// Have the ledger owner record the stopped persona at `slot`'s serving
    /// as ended at `tip` (`C12`). A save that did not hold is logged; the
    /// next tick sees the end unrecorded and asks again.
    fn record_serving_end(&self, slot: PSlot, tip: BlockHeight) -> Boxed<'_, ()>;

    /// Have the persona scan record the retirement of `persona`, at `slot`,
    /// that the owner ordered (`D5`): `true` once its record is sealed.
    fn record_retirement(&self, slot: PSlot, persona: PCanonicalId) -> Boxed<'_, bool>;
}
