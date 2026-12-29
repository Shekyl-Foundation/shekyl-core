// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The slots an open derives keys for (`REGISTERED_EXIT_OUTPUTS.md` REO-D4,
//! point 1): one function names the bundles and the exit keys, and a bundle
//! takes its exit destination from that set and from nowhere else. A
//! `#[path]` child of `assemble.rs`, so the function under test stays
//! private to it.

use super::*;
use crate::engine::key_actor::key_set::ExitKeySets;

const SEED: [u8; MASTER_SEED_BYTES] = [7u8; MASTER_SEED_BYTES];
const NETWORK: Network = Network::Testnet;

/// A staker bonded at a slot well behind the probe window, so its bundle
/// slot is one the window alone would not name.
fn bonded_behind_the_window() -> StakingBlock {
    StakingBlock {
        staking_enabled: true,
        bonded_slots: vec![500],
        ..Default::default()
    }
}

/// The exit keys of `slots`, each with its exit anchor read from
/// `staking`'s anchor cache or derived and kept, as the open does.
fn exit_keys_over(staking: &mut StakingBlock, slots: impl IntoIterator<Item = u32>) -> ExitKeySets {
    ExitKeySets::derive(&SEED, NETWORK, slots, |slot| {
        staking
            .slot_claim_anchors_or_derive(slot, |slot| {
                shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&SEED, NETWORK, slot)
            })
            .0
            .exit()
    })
    .expect("the exit keys derive")
}

/// Prepare a staker's stake engine over `open_slots` and `exit_keys`.
fn prepare(
    staking: &mut StakingBlock,
    open_slots: &OpenSlots,
    exit_keys: &ExitKeySets,
) -> Result<Option<PreparedStakeEngine>, OpenError> {
    let dir = tempfile::tempdir().expect("a wallet directory");
    Engine::<SoloSigner>::prepare_stake_engine_if_staker(
        &SEED,
        NETWORK,
        staking,
        None,
        Some(shekyl_p_store::StoreKey::from_bytes([9u8; 32])),
        &dir.path().join("staker"),
        open_slots,
        exit_keys,
        #[cfg(feature = "conformance")]
        SessionRngCheck::Os,
    )
}

/// The open's exit-key set covers every bundle slot, a bonded slot behind
/// the probe window included, and each bundle carries the destination of
/// the exit keys that set holds for its slot. Red edit: drop the bundle
/// slots from `OpenSlots::name`'s exit-key set, and the bonded slot's
/// bundle has no exit keys, so the open fails.
#[test]
fn every_bundle_takes_its_destination_from_the_opens_exit_keys() {
    let mut staking = bonded_behind_the_window();
    let open_slots = OpenSlots::name(&staking, None);
    assert!(
        open_slots.bundles.contains(&500),
        "the bonded slot has a bundle"
    );

    let exit_keys = exit_keys_over(&mut staking, open_slots.exit_keys.iter().copied());
    let ready = prepare(&mut staking, &open_slots, &exit_keys)
        .expect("every bundle slot has exit keys")
        .expect("a staker prepares an engine");

    assert_eq!(ready.bundles.len(), open_slots.bundles.len());
    for (slot, bundle) in &ready.bundles {
        let held = exit_keys
            .held(slot.to_raw())
            .expect("the open holds every bundle slot's exit keys");
        // The open read the slot's anchors from the cache it filled, and
        // the bundle carries both inside its destinations.
        let anchors = staking.slot_claim_anchors[&slot.to_raw()];
        assert_eq!(
            anchors,
            shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&SEED, NETWORK, slot.to_raw())
        );
        assert_eq!(
            bundle.custody.exit_destination(),
            &held.destination(&anchors),
            "slot {} carries the destination the open derived",
            slot.to_raw()
        );
        assert_eq!(bundle.payment_destination().anchor(), &anchors.persona());
        assert_eq!(bundle.custody.exit_destination().anchor(), &anchors.exit());
    }
}

/// A bundle slot the exit-key set lacks fails the open with its own error,
/// and no exit keys are derived for it a second time. Red edit: derive the
/// missing slot's exit keys inside the bundle loop, and the open succeeds.
#[test]
fn a_bundle_slot_outside_the_exit_key_set_fails_the_open() {
    let mut staking = bonded_behind_the_window();
    let open_slots = OpenSlots::name(&staking, None);
    let lacking = 500;
    let exit_keys = exit_keys_over(
        &mut staking,
        open_slots
            .exit_keys
            .iter()
            .copied()
            .filter(|&slot| slot != lacking),
    );

    let refused = prepare(&mut staking, &open_slots, &exit_keys);
    assert!(
        matches!(
            refused,
            Err(OpenError::Key(KeyError::BundleSlotWithoutExitKeys { slot })) if slot == lacking
        ),
        "a bundle slot with no exit keys must fail the open, got {:?}",
        refused.as_ref().map(|_| "a prepared stake engine")
    );
}

/// A wallet that opens no stake engine has no bundles, and its exit keys
/// are the probe window's.
#[test]
fn a_wallet_that_stakes_nothing_names_only_the_probe_window() {
    let staking = StakingBlock {
        persona_id_cache: [(0u32, 0u8), (1, 1), (2, 2)]
            .into_iter()
            .map(|(slot, byte)| (slot, shekyl_types::PCanonicalId::from_bytes([byte; 32])))
            .collect(),
        ..Default::default()
    };
    let open_slots = OpenSlots::name(&staking, None);
    assert!(open_slots.bundles.is_empty());
    assert_eq!(open_slots.exit_keys, [0, 1, 2].into_iter().collect());
}
