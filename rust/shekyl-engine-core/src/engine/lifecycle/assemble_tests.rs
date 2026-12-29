// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! S6 at the wallet open (conformance build only): the session self-cert
//! the open runs while it prepares a staker's stake engine, before any store
//! opens or any actor exists. A `#[path]` child of `assemble.rs`, so the
//! function under test stays private to it.

use super::*;

/// A source that gives the same word every time.
struct Stuck(u64);

impl EntropySource for Stuck {
    fn try_next_u64(&mut self) -> Result<u64, rand_core::Error> {
        Ok(self.0)
    }
}

/// A source that gives this computer's OS words for `left` reads, then
/// fails every read after: a source that dies during the grade.
struct DiesAfter {
    left: u32,
}

impl EntropySource for DiesAfter {
    fn try_next_u64(&mut self) -> Result<u64, rand_core::Error> {
        let Some(left) = self.left.checked_sub(1) else {
            return Err(rand_core::Error::from(
                std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).expect("non-zero"),
            ));
        };
        self.left = left;
        OsEntropy.try_next_u64()
    }
}

/// A source that fails the grade refuses the open with the unit
/// `OpenError::StakeRngSelfCertFailed`.
#[test]
fn a_failed_random_source_check_refuses_the_open() {
    let refused = certify_entropy(&mut Stuck(0x42));
    assert!(
        matches!(refused, Err(OpenError::StakeRngSelfCertFailed)),
        "a stuck source must refuse the open, got {refused:?}"
    );
}

/// A source that gives words and then fails a read during the grade
/// refuses the open, and does not unwind it: every read is fallible, so a
/// good first read protects nothing and is not relied on. Red edit: read
/// through `OsRngGapAdapter`'s panicking draw, and the source's failure
/// unwinds the test.
#[test]
fn a_source_that_dies_while_graded_refuses_the_open() {
    let refused = certify_entropy(&mut DiesAfter { left: 1_000 });
    assert!(
        matches!(refused, Err(OpenError::StakeRngSelfCertFailed)),
        "a source that dies during the grade must refuse the open, got {refused:?}"
    );
}

/// This computer's OS random source passes the check, so the open goes on.
/// One real grade per run keeps its one-in-a-million false alarm
/// negligible.
#[test]
fn the_os_random_source_passes_the_check() {
    let graded = SessionRngCheck::Os.run();
    assert!(
        graded.is_ok(),
        "this computer's OS random source must pass the session self-cert, got {graded:?}"
    );
}

/// A staker's open runs the check before its body store opens and before
/// any actor exists: the preparation the open calls refuses with
/// `StakeRngSelfCertFailed`, and the body store's file was never made.
/// Red edit: drop `rng_check.run()?` from `prepare_stake_engine_if_staker`,
/// and the preparation opens the body store and returns a prepared engine.
#[test]
fn a_staker_open_refuses_on_a_failed_source_before_its_body_store_opens() {
    let dir = tempfile::tempdir().expect("a wallet directory");
    let wallet_path = dir.path().join("staker");
    let mut staking = StakingBlock {
        staking_enabled: true,
        bonded_slots: vec![0],
        ..Default::default()
    };
    let open_slots = OpenSlots::name(&staking, None);
    let refused = Engine::<SoloSigner>::prepare_stake_engine_if_staker(
        &[7u8; MASTER_SEED_BYTES],
        Network::Testnet,
        &mut staking,
        None,
        Some(shekyl_p_store::StoreKey::from_bytes([9u8; 32])),
        &wallet_path,
        &open_slots,
        &crate::engine::key_actor::key_set::ExitKeySets::none(),
        SessionRngCheck::Source(Box::new(DiesAfter { left: 1_000 })),
    );
    assert!(
        matches!(refused, Err(OpenError::StakeRngSelfCertFailed)),
        "a staker open on a failed source must refuse, got {:?}",
        refused.as_ref().map(|_| "a prepared stake engine")
    );
    assert!(
        !shekyl_engine_file::paths::p_store_path_from(&wallet_path).exists(),
        "the refusal came before the body store opened"
    );
}

/// A wallet that is not a staker grades nothing: the preparation returns
/// before the check, so a source that would fail it is never read.
#[test]
fn a_wallet_that_is_not_a_staker_grades_nothing() {
    let dir = tempfile::tempdir().expect("a wallet directory");
    let prepared = Engine::<SoloSigner>::prepare_stake_engine_if_staker(
        &[7u8; MASTER_SEED_BYTES],
        Network::Testnet,
        &mut StakingBlock::default(),
        None,
        None,
        &dir.path().join("plain"),
        &OpenSlots::name(&StakingBlock::default(), None),
        &crate::engine::key_actor::key_set::ExitKeySets::none(),
        SessionRngCheck::Source(Box::new(DiesAfter { left: 0 })),
    );
    assert!(
        matches!(prepared, Ok(None)),
        "a wallet that is not a staker prepares no stake engine and refuses nothing"
    );
}
