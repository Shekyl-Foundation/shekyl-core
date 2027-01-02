// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shared C-4 fixtures for stake-engine and claim_orchestrator KATs.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_crypto_pq::account::{Network, MASTER_SEED_BYTES};
use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_exit_keys, ArchivalPKeys};
use shekyl_crypto_pq::output::construct_output;
use shekyl_curve_generators::biased_hash_to_point;
use shekyl_curve_tree::LeafSlot;
use shekyl_engine_state::pscan_state::{MintLineageOutput, PFundingOutputRecord};

use super::{PSlot, StakeEngineHandle};
use crate::engine::test_support::funding_record;

/// Deterministic test seed (matches the `archival_p` module's KAT fixture).
pub(crate) const TEST_SEED: [u8; MASTER_SEED_BYTES] = [0x33u8; MASTER_SEED_BYTES];

/// One tx-key for every fixture output (outputs differ by index).
pub(crate) const FIXTURE_TX_KEY: [u8; 32] = [0x5Au8; 32];

/// Derive a persona bundle for `p_slot` on mainnet.
/// Re-derivable on demand because `ArchivalPKeys` is `!Clone` and derivation
/// is deterministic — each spawn gets its own freshly-derived bundle.
pub(crate) fn derive_bundle(p_slot: u32) -> ArchivalPKeys {
    derive_archival_p_keys(
        &TEST_SEED,
        &derive_exit_keys(&TEST_SEED, Network::Mainnet, p_slot).expect("exit keys derive"),
        &shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(
            &TEST_SEED,
            Network::Mainnet,
            p_slot,
        ),
    )
    .expect("oracle derivation succeeds on mainnet")
}

/// An in-memory body store for a spawned stake actor. The actor owns the
/// writer; a fixture that only needs the actor never puts a shard in it.
pub(crate) fn ephemeral_body_store() -> shekyl_p_store::BodyStore {
    shekyl_p_store::BodyStore::open_ephemeral(shekyl_p_store::StoreKey::from_bytes([0x5a; 32]))
        .expect("ephemeral body store")
}

/// Spawn a handle over a pre-derived derive-forward set: `held` slots, of
/// which `bonded` carry a live bond. No persona serves: a test that needs
/// one serving hosts an owner whose load reads it
/// (`owner_test_world::serve`).
pub(crate) fn spawn_over(held: &[u32], bonded: &[u32]) -> StakeEngineHandle {
    spawn_over_on(
        crate::engine::prover_owner::ProverHandle::spawn(),
        held,
        bonded,
    )
}

/// [`spawn_over`], proving on `prover`: a test that holds the prover sees
/// what the stake engine does while a spend waits for its proofs.
pub(crate) fn spawn_over_on(
    prover: crate::engine::prover_owner::ProverHandle,
    held: &[u32],
    bonded: &[u32],
) -> StakeEngineHandle {
    let bundles: BTreeMap<PSlot, ArchivalPKeys> = held
        .iter()
        .map(|&s| (PSlot::from_raw(s), derive_bundle(s)))
        .collect();
    let bonded: BTreeSet<PSlot> = bonded.iter().map(|&s| PSlot::from_raw(s)).collect();
    StakeEngineHandle::spawn(
        bundles,
        bonded,
        ephemeral_body_store(),
        shekyl_network::ChainNetwork::HARNESS,
        prover,
        &crate::engine::stake_lifecycle::PendingAtOpen::empty(),
    )
}

/// A REAL P-paid output for `keys`: a funding record carrying the
/// exact public identity `construct_output` emitted (so the actor's
/// re-derivation chain — combined-ss recovery, spend/mask scalars,
/// per-output PQC keypair — reproduces the construction) plus the
/// matching curve-tree leaf with the REAL `CM.x` (`PL-D3`). The real value
/// is load-bearing: the signer re-derives the leaf opening from the
/// record's secrets and refuses if the leaf is not that derivation, and
/// the verifier's circuit opens the leaf to the backing key's point.
pub(crate) fn constructed_record(
    keys: &ArchivalPKeys,
    gindex: u64,
    height: u64,
    amount: u64,
    index_in_transaction: u64,
    lineage: MintLineageOutput,
) -> (PFundingOutputRecord, LeafSlot) {
    let (record, leaf, _entry) =
        constructed_record_with_entry(keys, gindex, height, amount, index_in_transaction, lineage);
    (record, leaf)
}

/// [`constructed_record`] plus the output's 64-byte `0x07` entry
/// (`CM ‖ record`, `PL-D3`) — what a test that ingests the output into a
/// real curve-tree client must publish for it, since the client slices one
/// entry per output and takes the commitment point from it.
pub(crate) fn constructed_record_with_entry(
    keys: &ArchivalPKeys,
    gindex: u64,
    height: u64,
    amount: u64,
    index_in_transaction: u64,
    lineage: MintLineageOutput,
) -> (PFundingOutputRecord, LeafSlot, [u8; 64]) {
    let constructed = construct_output(
        shekyl_crypto_pq::TxKey::seeded(FIXTURE_TX_KEY)
            .output_positions(usize::try_from(index_in_transaction).unwrap() + 1)
            .at(index_in_transaction)
            .unwrap(),
        shekyl_crypto_pq::recipient::SoloRecipient::mapped(
            keys.custody.spend_pk.as_canonical_bytes(),
            &keys.custody.x25519_pk,
            &keys.custody.ml_kem_ek,
            *keys.payment_destination().anchor(),
        ),
        amount,
    )
    .expect("fixture output constructs");
    let mut record = funding_record(0, gindex, height, amount, lineage);
    record.index_in_transaction = index_in_transaction;
    record.output_key = constructed.output_key;
    record.commitment = constructed.commitment;
    record.ciphertext_x25519 = constructed.kem_ciphertext_x25519;
    record.ciphertext_ml_kem = constructed.kem_ciphertext_ml_kem.clone();
    let leaf = LeafSlot {
        output_key: constructed.output_key,
        key_image_gen: biased_hash_to_point(constructed.output_key)
            .compress()
            .to_bytes(),
        commitment: constructed.commitment,
        cm_x: shekyl_fcmp::PqcLeafScalar::from_commitment_point(&constructed.pqc_leaf.point)
            .expect("constructed leaf commitment decompresses")
            .0,
    };
    (record, leaf, constructed.pqc_leaf.entry_bytes())
}

/// A reopen's read of the pending file, given to a stake engine that is
/// already running: a test that puts an earlier session's file in place
/// on an open wallet, or loads an owner from records it made, has no open
/// to read them. `false`, with nothing replaced, when an open owner is
/// hosted: the session's records are then the owner's. A fault the read
/// holds is kept as the open keeps it; a read that holds none clears
/// nothing, since only a load that holds ends a load's fault.
pub(crate) struct Reopened(pub(crate) crate::engine::stake_lifecycle::PendingAtOpen);

impl kameo::message::Message<Reopened> for super::StakeEngine {
    type Reply = bool;

    async fn handle(
        &mut self,
        msg: Reopened,
        _ctx: &mut kameo::message::Context<Self, Self::Reply>,
    ) -> bool {
        if self
            .owner
            .as_ref()
            .is_some_and(|owner| !owner.host.closed())
        {
            return false;
        }
        self.written.send_modify(|held| *held = msg.0.published());
        // A fault is kept as the open keeps it. None is cleared here: only
        // a load that holds clears one (`HostOwner`).
        if let Some(fault) = msg.0.fault() {
            self.unloaded.send_replace(Some(fault.clone()));
        }
        true
    }
}

impl StakeEngineHandle {
    /// Give the engine `opened` as its open's read ([`Reopened`]).
    pub(crate) async fn reopened(
        &self,
        opened: crate::engine::stake_lifecycle::PendingAtOpen,
    ) -> bool {
        self.actor
            .ask(Reopened(opened))
            .await
            .expect("the stake engine runs")
    }
}
