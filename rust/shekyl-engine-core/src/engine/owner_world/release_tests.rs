// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the owner hears from a release's round that read the persona's
//! record and found the exit not ready (`STAKE_LIFECYCLE.md` §6.6). Each
//! case runs [`run_release_round`], the call the engine's world makes, over
//! a node that answers one record, a ledger that answers one serving end,
//! and a stake engine that holds the persona's keys.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{json, Value};
use shekyl_archival_retention::{
    HoldingsDescriptor, HoldingsKind, ShardSet, RELEASE_COOLDOWN_EPOCHS,
};
use shekyl_curve_tree::CurveTreeClient;
use shekyl_rpc_client::{FeeRate, Rpc, RpcError};
use shekyl_types::{BlockHeight, ExitOutputsHash, PSlot};

use super::{run_release_round, ReleaseRoundParts, ReleaseSubject};
use crate::engine::bond_watch::ExitRegistration;
use crate::engine::curve_tree_actor::CurveTreeHandle;
use crate::engine::emission_claim::test_fixtures::{source_json, source_with};
use crate::engine::emission_source::{BondContext, EmissionClaimSource, ServeAnchor};
use crate::engine::fee_policy::ValidatedFeeEstimates;
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::prpc::WalletChainReader;
use crate::engine::stake_engine::test_fixtures::{derive_bundle, spawn_over};
use crate::engine::stake_lifecycle::{HeldCause, ProofResult, ReferenceBlock, ReleaseWait};
use crate::engine::traits::{FeeEstimates, LedgerEngine};

const SLOT: u32 = 5;
/// The settlement epoch every case's record is read in.
const READ_IN: u64 = 4 + RELEASE_COOLDOWN_EPOCHS;

/// A node that answers one claim source, synchronized at that source's
/// own tip, through the real reply envelope.
#[derive(Clone)]
struct RecordNode {
    source: Arc<Value>,
    status: Arc<Value>,
}

impl RecordNode {
    fn holding(source: &EmissionClaimSource) -> Self {
        let status = crate::engine::daemon::synced_chain_facts::DaemonStatusDocument {
            chain_count: source.chain_height,
            target_height: None,
            synchronized: true,
            top_hash: source.tip_hash,
            peered: true,
        }
        .to_value();
        Self {
            source: Arc::new(source_json(source)),
            status: Arc::new(status),
        }
    }
}

impl Rpc for RecordNode {
    fn post(
        &self,
        body: Vec<u8>,
    ) -> impl Send + std::future::Future<Output = Result<Vec<u8>, RpcError>> {
        let is_status = crate::engine::test_support::requested_method(&body)
            == crate::engine::test_support::method_name::<shekyl_rpc_client::wire::DaemonStatus>();
        let result = if is_status {
            (*self.status).clone()
        } else {
            (*self.source).clone()
        };
        let reply = serde_json::to_vec(&json!({ "result": result })).expect("the fixture encodes");
        async move { Ok(reply) }
    }
}

// A canned test node carries no network identity.
impl WalletChainReader for RecordNode {}

/// A ledger that answers the persona's serving end and the hash its join
/// must register.
#[derive(Clone)]
struct StoppedLedger {
    served_until: Option<BlockHeight>,
    expected: ExitOutputsHash,
}

impl LedgerEngine for StoppedLedger {
    async fn synced_height(&self) -> Result<Option<BlockHeight>, LedgerStopped> {
        Ok(None)
    }

    async fn staking_enabled(&self) -> Result<bool, LedgerStopped> {
        Ok(true)
    }

    async fn bonded_slots(&self) -> Result<Vec<u32>, LedgerStopped> {
        Ok(vec![SLOT])
    }

    async fn stopped_slots(&self) -> Result<BTreeSet<u32>, LedgerStopped> {
        Ok([SLOT].into())
    }

    async fn serving_ends(&self) -> Result<BTreeMap<u32, Option<BlockHeight>>, LedgerStopped> {
        Ok([(SLOT, self.served_until)].into())
    }

    async fn exit_registration(&self, _slot: u32) -> Result<ExitRegistration, LedgerStopped> {
        Ok(ExitRegistration {
            expected: Some(self.expected),
            sighted: None,
        })
    }
}

/// The hash the persona's release pays: its custody keys'.
fn pays() -> ExitOutputsHash {
    derive_bundle(SLOT)
        .custody
        .exit_outputs_hash()
        .expect("the custody keys hash their release")
}

/// The persona's record read in [`READ_IN`]: a bond of `bonded`, last
/// served at `last_served`, whose join registered `exit_outputs`.
fn record(
    bonded: u64,
    last_served: ServeAnchor,
    exit_outputs: ExitOutputsHash,
) -> EmissionClaimSource {
    let mut source = source_with(READ_IN, vec![1], vec![]);
    source.bond = Some(BondContext {
        join_settlement_epoch: 1,
        holdings: HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(vec![4]).expect("one shard"),
        },
        claimed_settlement_epochs: vec![1],
        bonded_total_atomic: bonded,
        bad_interval_count: 0,
        last_served,
        exit_outputs,
    });
    source
}

/// Of a release's refusals, each one that read the record and found the
/// exit not ready is the owner's wait of its own name: the cooldown with
/// the record's last served epoch, the last passes with the block serving
/// ended at, and the causes no block lifts. A record slashed to zero is
/// not a wait: the round fails, and the owner judges the zero from the
/// reading. Every case hands the owner the record as it was read.
///
/// Red edits, in `not_ready`: answer the cooldown as the last passes' wait;
/// answer a serving end not recorded as no wait (`None`).
#[tokio::test(flavor = "multi_thread")]
async fn a_release_not_ready_is_the_owners_wait_of_its_own_name() {
    let other = ExitOutputsHash::from_bytes([0xa7; 32]);
    let tip = |source: &EmissionClaimSource| {
        source
            .chain_height
            .tip()
            .expect("the fixture's chain has a tip")
    };
    let cooling = ServeAnchor::ServedAt(READ_IN);
    let stopped_at_the_tip = tip(&record(1_000_000, ServeAnchor::OutsideWindow, pays()));
    let cases = [
        (
            "the cooldown",
            record(1_000_000, cooling, pays()),
            None,
            ProofResult::NotReady(ReleaseWait::Cooldown {
                last_served: cooling.as_verify_operand(),
            }),
        ),
        (
            "the last passes",
            record(1_000_000, ServeAnchor::OutsideWindow, pays()),
            Some(stopped_at_the_tip),
            ProofResult::NotReady(ReleaseWait::LastPasses {
                served_until: stopped_at_the_tip,
            }),
        ),
        (
            "no serving end recorded",
            record(1_000_000, ServeAnchor::OutsideWindow, pays()),
            None,
            ProofResult::NotReady(ReleaseWait::Held(HeldCause::ServingEndNotRecorded)),
        ),
        (
            "a join that registered other outputs",
            record(1_000_000, ServeAnchor::OutsideWindow, other),
            None,
            ProofResult::NotReady(ReleaseWait::Held(HeldCause::PaysUnregisteredOutputs)),
        ),
        (
            "a bond slashed to zero",
            record(0, ServeAnchor::OutsideWindow, pays()),
            None,
            ProofResult::Failed,
        ),
    ];

    let stake = spawn_over(&[SLOT], &[]);
    let slot = PSlot::from_raw(SLOT);
    let persona = stake
        .persona_canonical_id(slot)
        .await
        .expect("the persona is held");
    let tree = CurveTreeHandle::spawn(CurveTreeClient::new());
    let one = || FeeRate::new(1).expect("a non-zero rate");
    for (what, source, served_until, expected) in cases {
        let ledger = StoppedLedger {
            served_until,
            expected: pays(),
        };
        let round = run_release_round(
            ReleaseRoundParts {
                rpc: &RecordNode::holding(&source),
                stake: &stake.actor,
                tree: &tree,
                ledger: &ledger,
                funding_records: &[],
                estimates: ValidatedFeeEstimates::try_new(FeeEstimates {
                    economy: one(),
                    standard: one(),
                    high: one(),
                })
                .expect("a well-formed snapshot"),
                tip: tip(&source),
                reorg_depth: shekyl_engine_state::MIN_REORG_DEPTH,
            },
            ReleaseSubject {
                slot,
                persona,
                claims_read_in: READ_IN,
                reserved: &[],
            },
            ReferenceBlock {
                height: tip(&source),
                hash: source.tip_hash.to_bytes(),
            },
        )
        .await;
        assert_eq!(round.result, expected, "{what}");
        assert!(
            round.reading.is_some(),
            "{what}: the record read is handed on"
        );
    }
}
