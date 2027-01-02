// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the Engine open/create/close lifecycle (`engine/lifecycle/`).
//!
//! Wired as a `#[path]` child of `lifecycle::tests`, so `use super::*`
//! resolves into the workflow module and private items stay testable;
//! the sibling file exists so the decomposition ratchet counts the
//! workflow file, not its test suite (the
//! `transfer/transfer_pending_tx_tests.rs` pattern).

use super::*;

use std::path::PathBuf;

use shekyl_address::Network;
use shekyl_crypto_pq::wallet_envelope::KdfParams;
use shekyl_crypto_pq::wallet_envelope::FILE_KEK_BYTES;
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::engine::test_support::dummy_daemon;

/// This suite's deterministic seed (multiplier 7).
fn fixed_seed() -> [u8; SEED_BYTES] {
    crate::engine::test_support::fixed_seed(7)
}

fn fixed_seed_other() -> [u8; SEED_BYTES] {
    let mut s = fixed_seed();
    s[0] ^= 0x55;
    s[31] ^= 0xAA;
    s
}

fn state_wrap_key_from_bytes(
    bytes: &[u8; FILE_KEK_BYTES],
) -> super::super::sealing_keys::StateWrapKey {
    use super::super::sealing_keys::StateWrapKey;
    StateWrapKey::from_region2_key(Zeroizing::new(*bytes))
}

#[tokio::test(flavor = "multi_thread")]
async fn drive_persistence_from_tokio_worker_does_not_panic() {
    tokio::spawn(async {
        super::drive_persistence(std::future::ready(()));
    })
    .await
    .expect("join");
}

fn assert_open_state_aead_failure(err: OpenError) {
    use super::super::error::PersistenceError;
    match err {
        OpenError::Persistence(PersistenceError::WalletFile(WalletFileError::Envelope(
            WalletEnvelopeError::InvalidPasswordOrCorrupt,
        )))
        | OpenError::Io(IoError::WalletFile(_)) => {}
        other => panic!("expected state AEAD failure on reopen, got {other:?}"),
    }
}

struct CreateFixture {
    _tmp: TempDir,
    base_path: PathBuf,
}

fn make_create_fixture() -> CreateFixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    CreateFixture {
        _tmp: tmp,
        base_path,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn create_full_then_open_full_round_trips_state() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse battery staple";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let created = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    assert_eq!(created.network(), network);
    assert_eq!(created.capability(), Capability::Full);
    assert_eq!(created.outstanding_pending_txs(), 0);
    // Close so the advisory lock is released before reopen.
    created.close(&creds).await.expect("close created wallet");

    let opened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen FULL wallet");
    assert!(matches!(opened, OpenedEngine::Loaded(_)));
    let wallet = opened.into_wallet();
    assert_eq!(wallet.network(), network);
    assert_eq!(wallet.capability(), Capability::Full);
}

/// A binary that fails its address-derivation self-check creates nothing:
/// the refusal names its platform and the wallet's directory stays empty.
/// Red edit: move `check_address_derivation` below `WalletFile::create`, and
/// the directory holds the new wallet.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_derivation_check_refuses_create_before_any_file() {
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse battery staple");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);

    let refused = {
        let _fails = crate::engine::lifecycle::support::DerivationCheckFails::new();
        Engine::<SoloSigner>::create(params, dummy_daemon()).err()
    };

    let Some(OpenError::DerivationSelfCheckFailed { platform }) = refused else {
        panic!("expected the derivation refusal, got {refused:?}");
    };
    assert!(platform.contains(std::env::consts::OS), "{platform}");
    assert!(platform.contains(std::env::consts::ARCH), "{platform}");
    let parent = fix.base_path.parent().expect("the fixture's directory");
    assert_eq!(
        std::fs::read_dir(parent)
            .expect("read the directory")
            .count(),
        0,
        "a refused create wrote a file"
    );
}

/// The same check runs at every open, before the wallet file is read: the
/// refusal leaves the file's bytes as they were, and the wallet opens once
/// the check passes. Red edit: delete the call in `open_full_inner`, and
/// this open succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_derivation_check_refuses_open_and_leaves_the_wallet() {
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse battery staple");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let created = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    created.close(&creds).await.expect("close");

    let parent = fix.base_path.parent().expect("the fixture's directory");
    let files = || {
        let mut files: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(parent)
            .expect("read the directory")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.is_file())
            .map(|path| {
                let bytes = std::fs::read(&path).expect("read");
                (path, bytes)
            })
            .collect();
        files.sort();
        files
    };
    let before = files();
    assert!(!before.is_empty(), "the fixture wrote a wallet");

    let refused = {
        let _fails = crate::engine::lifecycle::support::DerivationCheckFails::new();
        Engine::<SoloSigner>::open_full(
            &fix.base_path,
            &creds,
            network,
            dummy_daemon(),
            SafetyOverrides::none(),
        )
        .err()
    };
    assert!(
        matches!(refused, Some(OpenError::DerivationSelfCheckFailed { .. })),
        "expected the derivation refusal, got {refused:?}"
    );
    assert!(
        before == files(),
        "a refused open changed the wallet's files"
    );

    Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("the wallet opens once the check passes");
}

/// The `.curvetree` file a wallet stopped while it was being created left
/// (shekyl-dev #59: zeros, then redb's header without its magic number) is
/// refused at open as not a store, named for the remedy rather than as a
/// disk fault, and nothing of the wallet's is written. Once it is deleted
/// the wallet opens and makes the store again, whole and mode `0600`; a
/// staged file a stopped create left beside it is removed. Red edit: open
/// the store's file with `Database::create`, and the refusal is the I/O
/// fault the GUI lane saw (`-29013`).
#[tokio::test(flavor = "multi_thread")]
async fn a_curve_tree_file_that_is_not_a_store_is_refused_then_made_again() {
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse battery staple");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let created = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    created.close(&creds).await.expect("close");
    let tree = shekyl_engine_file::paths::curve_tree_store_path_from(&fix.base_path);
    let open = || {
        Engine::<SoloSigner>::open_full(
            &fix.base_path,
            &creds,
            network,
            dummy_daemon(),
            SafetyOverrides::none(),
        )
    };
    let dir = fix.base_path.parent().expect("a directory").to_path_buf();
    let files = || {
        let mut all: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(&dir)
            .expect("lists")
            .map(|entry| {
                let path = entry.expect("an entry").path();
                let bytes = std::fs::read(&path).expect("reads");
                (path, bytes)
            })
            .collect();
        all.sort();
        all
    };

    let mut found = vec![0u8; 73_728];
    found[9..16].copy_from_slice(&[0x04, 0, 0, 0, 0x10, 0, 0]);
    std::fs::write(&tree, &found).expect("the half-made store");
    let before = files();
    let refused = open().err();
    assert!(
        matches!(
            &refused,
            Some(OpenError::Io(IoError::CurveTreeStore {
                fault: shekyl_curve_tree::StoreOpenFault::NotAStore,
                ..
            }))
        ),
        "{refused:?}"
    );
    assert!(before == files(), "a refused open wrote the wallet's files");

    std::fs::remove_file(&tree).expect("the remedy");
    let staged = shekyl_os_account::private_file::staged_file::<
        shekyl_os_account::private_file::Create,
    >(&tree);
    shekyl_os_account::private_file::write_private(&staged, &found[..4096])
        .expect("a stopped create's staged file");
    open()
        .expect("the wallet opens and makes its store again")
        .into_wallet()
        .close(&creds)
        .await
        .expect("close");
    assert!(!staged.exists(), "the staged file stayed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&tree).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

/// A staker's `.pstore` file that is not a store is refused at open with
/// its own fault, not as an internal one, and once it is deleted the wallet
/// opens and makes it again. Red edit: map every body-store open failure to
/// `IoError::PStore`.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_store_file_that_is_not_a_store_is_refused_then_made_again() {
    let (tmp, engine) = crate::engine::test_support::staker_engine(3, 7).await;
    let creds = crate::engine::test_support::test_creds();
    let network = engine.network();
    engine.close(&creds).await.expect("close");
    let base = tmp.path().join("wallet");
    let bodies = shekyl_engine_file::paths::p_store_path_from(&base);
    std::fs::write(&bodies, []).expect("an empty file");
    let open = || {
        Engine::<SoloSigner>::open_full(
            &base,
            &creds,
            network,
            dummy_daemon(),
            SafetyOverrides::none(),
        )
    };
    let refused = open().err();
    assert!(
        matches!(
            &refused,
            Some(OpenError::Io(IoError::BodyStoreNotAStore { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(&bodies).unwrap(), Vec::<u8>::new());
    std::fs::remove_file(&bodies).expect("the remedy");
    let wallet = open().expect("the wallet opens").into_wallet();
    assert!(wallet.stake_handle().is_some(), "still a staker");
    wallet.close(&creds).await.expect("close");
}

/// `CURVE_TREE_CLIENT.md` §11 and §11.1: when `close` returns, the
/// wallet's curve-tree store and persona body store are closed, so either
/// file opens at once, with no retry anywhere. Checked on the files
/// themselves, straight after the close: a whole-engine reopen does enough
/// work before it reaches them to hide the race, which is why the
/// two-second poll this replaced failed only under load. The body store is
/// opened under a wrong key, so a closed file answers `KeyRejected` and a
/// still-held one a lock error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_wallet_has_closed_its_stores() {
    let (tmp, mut engine) = crate::engine::test_support::staker_engine(3, 7).await;
    let base = tmp.path().join("wallet");
    let creds = crate::engine::test_support::test_creds();
    let network = engine.network();
    for round in 0..10 {
        engine
            .close(&creds)
            .await
            .unwrap_or_else(|e| panic!("round {round}: close: {e:?}"));
        let body_store = shekyl_p_store::BodyStore::open(
            shekyl_engine_file::paths::p_store_path_from(&base),
            shekyl_p_store::StoreKey::from_bytes([0x01; 32]),
        );
        assert!(
            matches!(body_store, Err(shekyl_p_store::StoreError::KeyRejected)),
            "round {round}: the body store is still held: {:?}",
            body_store.as_ref().err()
        );
        drop(
            shekyl_curve_tree::CurveTreeClient::open(
                shekyl_engine_file::paths::curve_tree_store_path_from(&base),
            )
            .unwrap_or_else(|e| panic!("round {round}: the curve-tree store is still held: {e:?}")),
        );
        engine = Engine::<SoloSigner>::open_full(
            &base,
            &creds,
            network,
            dummy_daemon(),
            SafetyOverrides::none(),
        )
        .unwrap_or_else(|e| panic!("round {round}: reopen: {e:?}"))
        .into_wallet();
        assert!(
            engine.stake_handle().is_some(),
            "round {round}: still a staker"
        );
    }
    engine.close(&creds).await.expect("final close");
}

/// The bond-watch probe cache is built **unconditionally** — a
/// never-staked wallet's create derives the public persona ids for the
/// `0..=W` window (SA-R-6 from-seed reconstruction: the principal scan
/// and the credential-less `rescan_blockchain` always have candidates),
/// and a reopen loads the persisted map bit-identically instead of
/// re-paying the derivation.
#[tokio::test(flavor = "multi_thread")]
async fn create_and_open_build_the_bond_watch_probe_cache_unconditionally() {
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"probe cache unconditional");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let created = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    let w = super::super::stake_engine::ARCHIVAL_PERSONA_PROBE_WINDOW;
    let at_create = created.ledger_copy().staking.persona_id_cache.clone();
    assert!(!created.ledger_copy().staking.staking_enabled, "non-staker");
    assert_eq!(
        at_create.len(),
        (w + 1) as usize,
        "create derives ids for the full 0..=W window"
    );
    assert!(at_create.contains_key(&0) && at_create.contains_key(&w));
    created.close(&creds).await.expect("close");

    let reopened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen")
    .into_wallet();
    assert_eq!(
        reopened.ledger_copy().staking.persona_id_cache,
        at_create,
        "the persisted cache reloads identically (derive-once semantics)"
    );
    // A wallet that is not a staker derives no bundle, and its release
    // watch still covers the window: it caches the anchors of exactly the
    // watched slots, whose exit anchors the key owner holds (§12.8).
    assert!(
        reopened
            .ledger_copy()
            .staking
            .slot_claim_anchors
            .keys()
            .eq(at_create.keys()),
        "a non-staker caches the watched slots' anchors"
    );
}

/// `PQ_OUTPUT_KEY_CUSTODY.md` §12.8: a staker's open caches the two claim
/// anchors of every slot its release watch covers and every slot it
/// derives a bundle for (bonded slot 3, and the cursor 4 with the two after
/// it), each the seed's derivation for that slot. The close saves the map: the wallet file read with no open pass
/// holds it, and a reopen loads it as it was. The file read is what tells
/// a saved map from one the reopen derived again, since both hold the same
/// bytes. Red edits: drop the open's fill and the map is empty; mark the
/// field `serde(skip)` and the first assertion fails, since the engine's
/// ledger copy is read through its encoding. Which anchor is which is held
/// by `kat_slot_claim_anchor_v1.rs`, against the vectors.
#[tokio::test(flavor = "multi_thread")]
async fn a_staker_open_caches_each_bundle_slot_s_claim_anchors() {
    let (tmp, engine) = crate::engine::test_support::staker_engine(3, 7).await;
    let creds = crate::engine::test_support::test_creds();
    let network = engine.network();
    let cached = engine.ledger_copy().staking.slot_claim_anchors.clone();
    let watched = engine.ledger_copy().staking.persona_id_cache.clone();
    let expected: std::collections::BTreeSet<u32> =
        watched.keys().copied().chain([3, 4, 5, 6]).collect();
    assert_eq!(
        cached
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        expected,
        "the watched slots, the bonded slot and the lookahead"
    );
    let master = shekyl_crypto_pq::account::normalize_seed(&fixed_seed());
    let slot_3 = shekyl_crypto_pq::archival_p::derive_slot_claim_anchors(&master, network, 3);
    assert_eq!(cached[&3], slot_3, "slot 3's row is the seed's pair");
    assert_ne!(slot_3.persona(), slot_3.exit(), "two anchors, not one");
    engine.close(&creds).await.expect("close");

    // The saved file, read without the open that would fill the cache.
    let base = tmp.path().join("wallet");
    {
        let (_file, outcome) = shekyl_engine_file::WalletFile::open(
            &base,
            creds.password(),
            network,
            SafetyOverrides::none(),
        )
        .expect("wallet file open");
        let shekyl_engine_file::OpenOutcome::StateLoaded(saved) = outcome else {
            panic!("the closed wallet saved its state");
        };
        assert_eq!(
            saved.staking.slot_claim_anchors, cached,
            "the close saved the cache"
        );
    }

    let reopened = Engine::<SoloSigner>::open_full(
        &base,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen")
    .into_wallet();
    assert_eq!(
        reopened.ledger_copy().staking.slot_claim_anchors,
        cached,
        "the saved cache reloads as it was"
    );
    reopened.close(&creds).await.expect("close");
}

/// An unreadable pscan seal disables the bond watch for the session:
/// the retired refusal set is unknown (not empty), so sighting
/// adoption would be unsound — a persistent decode failure would
/// otherwise re-adopt durably retired slots on every rescan with no
/// arm #2 run to drop them. Negative-controlled: the same wallet with
/// an ABSENT seal (fresh restore, `Ok(None)`) arms the watch from the
/// probe cache, so the assertion pair fails if the gate is dropped
/// (both legs armed) or over-applied (both legs empty).
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_pscan_seal_disables_the_bond_watch() {
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"unreadable seal disables watch");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create")
        .close(&creds)
        .await
        .expect("close after create");

    // Control leg: no pscan seal exists yet => `Ok(None)` => the watch
    // arms over the whole probe cache (a fresh restore is the flagship
    // reconstruction path and must stay watched).
    let healthy = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("healthy open")
    .into_wallet();
    assert!(
        healthy.refresh.bond_watch_is_armed(),
        "control: an absent seal arms the watch"
    );
    healthy.close(&creds).await.expect("close healthy");

    // Corrupt leg: garbage where the seal should be => `Err` => the
    // wallet still opens (funds access must not hang on the staking
    // seal) but the watch is disabled.
    let pscan_path = shekyl_engine_file::paths::pscan_state_path_from(&fix.base_path);
    std::fs::write(&pscan_path, b"not a sealed pscan state").expect("write garbage seal");
    let degraded = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("the wallet still opens on an unreadable staking seal")
    .into_wallet();
    assert!(
        !degraded.refresh.bond_watch_is_armed(),
        "an unreadable seal must disable the bond watch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn open_full_with_wrong_password_returns_incorrect_password() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    let bad_password: &[u8] = b"WRONG PASSWORD";
    let bad_creds = Credentials::password_only(bad_password);
    let err = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &bad_creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect_err("wrong password must refuse");
    assert!(matches!(err, OpenError::IncorrectPassword), "got {err:?}");
}

/// SA-R1-a: an open carrying the first-stake intent spawns the
/// StakeEngine for a NON-staker (`staking_enabled` still false), and an
/// aborted first-stake (intent open, then close with no persist) leaves
/// **nothing durable** — the next plain open is a plain non-staker open.
/// The intent is transient by construction (a call parameter, never
/// persisted): this test is the pin's executable form.
#[tokio::test(flavor = "multi_thread")]
async fn stake_intent_spawns_transiently_and_aborts_clean() {
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    // Plain open: a non-staker gets no StakeEngine (the existing gate).
    let plain = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("plain open")
    .into_wallet();
    assert!(!plain.has_stake_engine(), "non-staker: no actor");
    assert!(!plain.ledger_copy().staking.staking_enabled);
    plain.close(&creds).await.expect("close plain");

    // Intent open: the actor spawns pre-persist (SA-R1-a), while the
    // durable staking state is untouched.
    let intent = Engine::<SoloSigner>::open_full_with_stake_intent(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
        0,
    )
    .expect("intent open")
    .into_wallet();
    assert!(intent.has_stake_engine(), "intent open spawns the actor");
    assert!(
        !intent.ledger_copy().staking.staking_enabled,
        "the intent flips nothing durable"
    );
    // Abort: close without persisting a bond record.
    intent
        .close(&creds)
        .await
        .expect("close aborted first-stake");

    // The abort left nothing: a plain reopen is a plain non-staker open.
    let after = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen after abort")
    .into_wallet();
    assert!(
        !after.has_stake_engine(),
        "aborted intent must not stick (SA-R1-a pin: transient, never persisted)"
    );
    assert!(!after.ledger_copy().staking.staking_enabled);
    assert!(after.ledger_copy().staking.bonded_slots.is_empty());
}

/// Integrated refusal paths of `Engine::stake_entry` (rule 82 taxonomy),
/// and the W1 invariant: a refusal writes **nothing durable** — the
/// wallet remains a clean non-staker after any pre-persist failure.
#[tokio::test(flavor = "multi_thread")]
async fn first_stake_refuses_cleanly_before_the_durable_point() {
    use crate::engine::{StakeError, StakeRequest};
    use tokio::sync::RwLock;

    let stake = StakeRequest::SupportCompleteTree {
        amount: shekyl_units::AtomicUnits::from_raw(1_000_000_000_000),
    };
    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    // No StakeEngine resident (plain open, no intent): the continuation
    // refuses with the internal-sequencing arm — never a partial write.
    let plain = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("plain open")
    .into_wallet();
    let arc = std::sync::Arc::new(RwLock::new(plain));
    let err = Engine::stake_entry(arc.clone(), 0, stake.clone())
        .await
        .expect_err("no stake engine must refuse");
    assert!(matches!(err, StakeError::NoStakeEngine), "got {err:?}");
    {
        let g = arc.read().await;
        assert!(!g.ledger_copy().staking.staking_enabled);
        assert!(g.ledger_copy().staking.bonded_slots.is_empty());
    }
    let plain = std::sync::Arc::try_unwrap(arc)
        .unwrap_or_else(|_| panic!("sole owner"))
        .into_inner();
    plain.close(&creds).await.expect("close");

    // Intent open (actor resident), unreachable daemon: the first
    // pre-persist step to touch the daemon (the fee estimate) fails →
    // the `FeeEstimate` arm (a daemon fault, deliberately NOT a funding
    // "fund and retry" misdiagnosis — rule 82), and — the W1
    // pin — nothing durable was written: the wallet reopens as a plain
    // non-staker.
    let intent = Engine::<SoloSigner>::open_full_with_stake_intent(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
        0,
    )
    .expect("intent open")
    .into_wallet();
    let arc = std::sync::Arc::new(RwLock::new(intent));
    let err = Engine::stake_entry(arc.clone(), 0, stake.clone())
        .await
        .expect_err("unreachable daemon must refuse pre-persist");
    assert!(matches!(err, StakeError::FeeEstimate(_)), "got {err:?}");
    {
        let g = arc.read().await;
        assert!(
            !g.ledger_copy().staking.staking_enabled,
            "W1: a pre-persist refusal writes nothing durable"
        );
        assert!(g.ledger_copy().staking.bonded_slots.is_empty());
    }
    let intent = std::sync::Arc::try_unwrap(arc)
        .unwrap_or_else(|_| panic!("sole owner"))
        .into_inner();
    intent.close(&creds).await.expect("close");

    let after = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen")
    .into_wallet();
    assert!(!after.has_stake_engine(), "still a clean non-staker");
}

/// SP-R0 arm #2 — the open-time records-driven clean: a durably RETIRED
/// slot is dropped from the live hint before derive (no evidence gate —
/// the wallet's own ledger), and an emptied hint reverts the wallet to
/// a non-staker; an unrelated retired slot leaves the live one alone.
#[tokio::test(flavor = "multi_thread")]
async fn retired_records_clean_the_live_hint_at_open() {
    use shekyl_engine_state::pscan_cursor::PScanCursor;
    use shekyl_engine_state::pscan_state::{PScanState, RetiredPersonaRecord};
    use shekyl_types::{PCanonicalId, PSlot, SettlementEpoch};
    // The state's version is stamped by `PScanState::new`. It is pinned by
    // `pscan_state::tests::a_version_10_file_is_refused_as_stale_not_decoded`;
    // the schema snapshot pins the type's shape, not the number.

    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    engine
        .persist_bond_record(PSlot::from_raw(0))
        .await
        .expect("persist");
    engine.close(&creds).await.expect("close");

    let seal_retired = |slots: &[u32]| {
        let (file, _outcome) = shekyl_engine_file::WalletFile::open(
            &fix.base_path,
            b"correct horse",
            network,
            SafetyOverrides::none(),
        )
        .expect("file open");
        let key = super::super::sealing_keys::state_wrap_key_from_wallet_file(&file);
        let state = PScanState::new(
            PScanCursor::genesis(),
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
            Vec::new(),
            Vec::new(),
            slots
                .iter()
                .map(|&slot| RetiredPersonaRecord {
                    p_slot: PSlot::from_raw(slot),
                    p_canonical_id: PCanonicalId::from_bytes(
                        [u8::try_from(slot).unwrap_or(0xFF); 32],
                    ),
                    release_epoch: SettlementEpoch::from_raw(0),
                    retired_epoch: SettlementEpoch::from_raw(30),
                })
                .collect(),
            std::collections::BTreeMap::new(),
        );
        file.save_pscan_state(key.as_bytes(), &state.to_postcard_bytes().expect("encode"))
            .expect("seal");
    };

    // Unrelated retired slot: the live slot survives, still a staker.
    seal_retired(&[5]);
    let opened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("open")
    .into_wallet();
    assert!(opened.ledger_copy().staking.staking_enabled);
    assert!(opened.ledger_copy().staking.bonded_slots.contains(&0));
    assert!(opened.has_stake_engine());
    opened.close(&creds).await.expect("close");

    // The bonded slot itself retired: cleaned, reverted, no actor.
    seal_retired(&[5, 0]);
    let opened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("open")
    .into_wallet();
    assert!(
        !opened.ledger_copy().staking.staking_enabled,
        "an emptied hint reverts the wallet to a non-staker"
    );
    assert!(opened.ledger_copy().staking.bonded_slots.is_empty());
    assert!(
        !opened.has_stake_engine(),
        "no actor for a fully-retired wallet"
    );
    opened.close(&creds).await.expect("close");
}

/// A staker whose `.wallet.pscan` was sealed under
/// `PSCAN_STATE_VERSION_KEYLESS_JOIN` (its joins recorded as the retired
/// byte `0`, `FN_DSA_HYBRID.md` `FND-18`) is refused at the staking-scan
/// start with the typed version refusal — the seal path and both versions —
/// not the detail-free `LoadFailed`. The wallet itself still opens (an
/// unreadable seal degrades the staking reads, it does not hold funds
/// hostage); it is the tenant's open-time `start_pscan_if_staker` that
/// refuses, and this is what it refuses with. The server log prints this
/// error, so the path is the seal's path.
///
/// Bites against a `start_pscan` that boxes every store error into
/// `LoadFailed`, and against a seal writer that stops stamping the version
/// first (the gate would then not fire). Does NOT cover the message a
/// client sees — that is the wallet-rpc mapping's test
/// (`wallet-contract::error::tests::
/// a_stale_staking_scan_file_is_named_with_both_versions_and_the_remedy`).
/// A nested cursor mismatch staying `LoadFailed` is
/// `start_tests::a_cursor_version_mismatch_is_not_the_file_format`.
/// Red edit: drop the `PSCAN_STATE_BLOCK` arm in `pscan_load_failure`; the
/// match below then sees `LoadFailed`.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_pscan_seal_refuses_the_staker_start_naming_the_file_and_versions() {
    use crate::engine::PScanStartError;
    use shekyl_engine_state::pscan_state::{PSCAN_STATE_VERSION, PSCAN_STATE_VERSION_KEYLESS_JOIN};
    use shekyl_types::PSlot;

    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    engine
        .persist_bond_record(PSlot::from_raw(0))
        .await
        .expect("persist");
    engine.close(&creds).await.expect("close");

    // A seal whose leading word is the keyless-join schema, written through
    // the production seal path. The body is what that writer could have left
    // (the gate refuses before reading it, so its parse is moot).
    {
        let (file, _outcome) = shekyl_engine_file::WalletFile::open(
            &fix.base_path,
            b"correct horse",
            network,
            SafetyOverrides::none(),
        )
        .expect("file open");
        let key = super::super::sealing_keys::state_wrap_key_from_wallet_file(&file);
        // postcard's varint for this `u32` is the single byte of the word
        // (this crate does not depend on postcard; `pscan_state::tests::
        // a_version_10_file_is_refused_as_stale_not_decoded` encodes the same
        // prefix through postcard and the gate reads both identically).
        let version = u8::try_from(PSCAN_STATE_VERSION_KEYLESS_JOIN)
            .expect("the keyless-join schema word is one postcard byte");
        let mut keyless_join_seal = vec![version];
        keyless_join_seal.extend_from_slice(&[0xff; 8]);
        file.save_pscan_state(key.as_bytes(), &keyless_join_seal)
            .expect("seal");
    }

    let opened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("the wallet opens; the stale seal refuses at the scan start, not here")
    .into_wallet();
    assert!(
        opened.has_stake_engine(),
        "a staker derives its persona at open"
    );
    let expected_path = shekyl_engine_file::paths::pscan_state_path_from(&fix.base_path);

    let arc = std::sync::Arc::new(tokio::sync::RwLock::new(opened));
    match Engine::<SoloSigner>::start_pscan(arc.clone()).await {
        Err(PScanStartError::StateFileVersionUnsupported {
            path,
            found,
            expected,
        }) => {
            assert_eq!(path, expected_path, "the log line carries the seal path");
            assert_eq!(found, PSCAN_STATE_VERSION_KEYLESS_JOIN);
            assert_eq!(expected, PSCAN_STATE_VERSION);
        }
        Ok(_) => panic!("a keyless-join seal must refuse the scan start"),
        Err(other) => panic!("expected the typed version refusal, got {other:?}"),
    }

    // The single-flight slot was released on the refusal (RAII guard), so a
    // second start refuses the same way rather than with `AlreadyRunning`.
    assert!(matches!(
        Engine::<SoloSigner>::start_pscan(arc.clone()).await,
        Err(PScanStartError::StateFileVersionUnsupported {
            found: PSCAN_STATE_VERSION_KEYLESS_JOIN,
            ..
        })
    ));
}

/// Phase 1 query surface: `Engine::primary_address` assembles the
/// wallet's one reusable address from the `KeyActor`'s cached
/// public projection and the engine's cached network, and the
/// result survives an encode → decode round trip through the
/// `shekyl-address` codec.
#[tokio::test(flavor = "multi_thread")]
async fn primary_address_renders_and_round_trips() {
    use crate::engine::ShekylAddress;

    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse");
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let wallet = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");

    let addr = wallet.primary_address();
    assert_eq!(addr.network, network);

    let encoded = addr.encode().expect("encode primary address");
    let decoded = ShekylAddress::decode_for_network(&encoded, network)
        .expect("decode primary address for the wallet's network");
    assert_eq!(decoded.spend_key, addr.spend_key);
    assert_eq!(decoded.view_key, addr.view_key);
    assert_eq!(decoded.ml_kem_encap_key, addr.ml_kem_encap_key);

    wallet.close(&creds).await.expect("close");
}

#[tokio::test(flavor = "multi_thread")]
async fn open_full_with_wrong_network_returns_network_mismatch() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let wallet_network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    // Stagenet was used at create time; ask Mainnet.
    let other = Network::Mainnet;
    let err = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        other,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect_err("network mismatch must refuse");
    match err {
        OpenError::NetworkMismatch { wallet, expected } => {
            assert_eq!(wallet, wallet_network);
            assert_eq!(expected, other);
        }
        other => panic!("expected NetworkMismatch, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn change_password_rewraps_envelope_then_reopen_uses_new_password() {
    let fix = make_create_fixture();
    let p_old: &[u8] = b"old password";
    let p_new: &[u8] = b"new password";
    let creds_old = Credentials::password_only(p_old);
    let creds_new = Credentials::password_only(p_new);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds_old, &seed);
    let network = params.network;
    let mut wallet =
        Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    wallet
        .change_password(&creds_old, &creds_new, None)
        .expect("rotate password");
    wallet.close(&creds_new).await.expect("close after rotate");

    // Old password must refuse.
    let err = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds_old,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect_err("old password must refuse after rotation");
    assert!(matches!(err, OpenError::IncorrectPassword), "got {err:?}");

    // New password succeeds.
    let _ = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds_new,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen with new password");
}

/// FOLLOWUPS V3.0: verify the rotated envelope round-trips against an
/// *independently constructed* [`WalletFile::open`] call rather than
/// only against [`Engine::open_full`]. This pins the full
/// I/O ↔ KDF ↔ AEAD chain at the orchestrator layer: if
/// `change_password` left the on-disk envelope in any state the
/// wallet-file layer alone cannot decode, this test fails even when
/// the orchestrator's own reopen path happens to succeed off cached
/// bytes.
#[tokio::test(flavor = "multi_thread")]
async fn change_password_round_trips_via_independent_wallet_file_open() {
    let fix = make_create_fixture();
    let p_old: &[u8] = b"old password";
    let p_new: &[u8] = b"new password";
    let creds_old = Credentials::password_only(p_old);
    let creds_new = Credentials::password_only(p_new);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds_old, &seed);
    let network = params.network;
    let mut wallet =
        Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    wallet
        .change_password(&creds_old, &creds_new, None)
        .expect("rotate password");
    wallet.close(&creds_new).await.expect("close after rotate");

    // Old password must refuse at the wallet-file layer with the
    // envelope's deliberately-indistinct AEAD failure.
    let err = WalletFile::open(&fix.base_path, p_old, network, SafetyOverrides::none())
        .expect_err("old password must refuse at the wallet-file layer");
    assert!(
        matches!(
            err,
            WalletFileError::Envelope(WalletEnvelopeError::InvalidPasswordOrCorrupt)
        ),
        "got {err:?}"
    );

    // New password opens through the wallet-file layer alone, finds
    // the persisted state (close saved it), and reports FULL.
    let (file, outcome) = WalletFile::open(&fix.base_path, p_new, network, SafetyOverrides::none())
        .expect("independent WalletFile::open with new password");
    assert_eq!(file.capability(), Capability::Full);
    assert!(
        matches!(outcome, shekyl_engine_file::OpenOutcome::StateLoaded(_)),
        "expected StateLoaded after a clean close, got {outcome:?}"
    );
}

/// Companion to the round-trip test above: a rotation that also
/// changes KDF parameters must rewrite the envelope header so the
/// new cost parameters govern subsequent opens. Asserted via
/// [`inspect_keys_file`](shekyl_crypto_pq::wallet_envelope::inspect_keys_file)
/// on the raw on-disk bytes — open-success alone cannot distinguish
/// "new KDF recorded" from "new KDF silently dropped", because
/// `open` reads whatever parameters the header declares.
#[tokio::test(flavor = "multi_thread")]
async fn change_password_with_new_kdf_rewrites_envelope_header() {
    use shekyl_crypto_pq::wallet_envelope::inspect_keys_file;
    use shekyl_engine_file::paths::keys_path_from;

    let fix = make_create_fixture();
    let p_old: &[u8] = b"old password";
    let p_new: &[u8] = b"new password";
    let creds_old = Credentials::password_only(p_old);
    let creds_new = Credentials::password_only(p_new);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds_old, &seed);
    let network = params.network;
    let created_kdf = params.kdf;
    // Still minimum-wall-clock, but distinguishable from the
    // create-time parameters.
    let rotated_kdf = KdfParams {
        m_log2: created_kdf.m_log2,
        t: created_kdf.t + 1,
        p: created_kdf.p,
    };

    let mut wallet =
        Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    wallet
        .change_password(&creds_old, &creds_new, Some(rotated_kdf))
        .expect("rotate password with new KDF params");
    wallet.close(&creds_new).await.expect("close after rotate");

    let keys_bytes = std::fs::read(keys_path_from(&fix.base_path)).expect("read rotated keys file");
    let header = inspect_keys_file(&keys_bytes).expect("inspect rotated keys file header");
    assert_eq!(header.kdf.m_log2, rotated_kdf.m_log2);
    assert_eq!(header.kdf.t, rotated_kdf.t);
    assert_eq!(header.kdf.p, rotated_kdf.p);

    // And the rewritten header actually governs an independent open.
    let (file, _outcome) =
        WalletFile::open(&fix.base_path, p_new, network, SafetyOverrides::none())
            .expect("independent WalletFile::open after KDF rotation");
    assert_eq!(file.capability(), Capability::Full);
}

#[tokio::test(flavor = "multi_thread")]
async fn open_full_after_state_file_deleted_returns_restored_from_height() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let restore_height = u64::from(params.restore_height_hint);
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    // Delete the state file to force the lost-state recovery
    // path. The keys file is left intact.
    let state_path = {
        let mut p = fix.base_path.clone();
        // `shekyl_engine_file` writes `<base>.keys` and
        // `<base>` (no extension) — match the latter.
        assert!(p.set_extension(""), "base path should have no extension");
        p
    };
    std::fs::remove_file(&state_path).expect("delete state file");

    let opened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen after state loss");
    match opened {
        OpenedEngine::Restored {
            wallet,
            from_height,
        } => {
            assert_eq!(from_height, restore_height);
            assert_eq!(wallet.capability(), Capability::Full);
        }
        OpenedEngine::Loaded(_) => panic!("expected Restored, got Loaded"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn close_with_outstanding_reservation_returns_outstanding_pending_tx() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let wallet = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");

    use super::super::local_pending_tx::ConsumerHeldEntry;

    let id = super::super::pending::ReservationId::new(0);
    wallet
        .pending
        .state
        .lock()
        .expect("pending state lock not poisoned")
        .consumer_held
        .insert(id, ConsumerHeldEntry::for_outstanding_test(vec![0xAB; 64]));

    let count_before = wallet.outstanding_pending_txs();
    assert_eq!(count_before, 1);

    let err = wallet
        .close(&creds)
        .await
        .expect_err("close must refuse with outstanding reservation");
    match err {
        OpenError::OutstandingPendingTx { outstanding } => assert_eq!(
            outstanding,
            super::super::pending::OutstandingReservations {
                unsubmitted: vec![id],
                submitting: 0,
            },
            "the refusal names the built handle the caller can submit or discard"
        ),
        other => panic!("expected OutstandingPendingTx, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn persist_for_close_keeps_engine_on_outstanding_reservation() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let wallet = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");

    use super::super::local_pending_tx::ConsumerHeldEntry;

    let id = super::super::pending::ReservationId::new(0);
    wallet
        .pending
        .state
        .lock()
        .expect("pending state lock not poisoned")
        .consumer_held
        .insert(id, ConsumerHeldEntry::for_outstanding_test(vec![0xAB; 64]));

    let count_before = wallet.outstanding_pending_txs();
    assert_eq!(count_before, 1);

    // Non-consuming flush must leave `wallet` usable (RPC restore path).
    let err = wallet
        .persist_for_close()
        .await
        .expect_err("persist_for_close must refuse with outstanding reservation");
    match err {
        OpenError::OutstandingPendingTx { outstanding } => assert_eq!(
            outstanding,
            super::super::pending::OutstandingReservations {
                unsubmitted: vec![id],
                submitting: 0,
            },
            "the refusal names the built handle the caller can submit or discard"
        ),
        other => panic!("expected OutstandingPendingTx, got {other:?}"),
    }
    assert_eq!(wallet.outstanding_pending_txs(), count_before);
    wallet
        .close(&creds)
        .await
        .expect_err("still outstanding after failed persist");
}

/// A wallet carries no preferences file (Rick, 2026-11-21: the prefs file is
/// deleted), so a `<base>.prefs.toml` / `.prefs.toml.hmac` pair an earlier
/// build left beside it is no longer read: opening and closing the wallet
/// leaves the pair byte for byte as it was and sets nothing aside. The pair
/// here does not verify on purpose: the deleted loader quarantined such a
/// pair as tampered, renaming both files.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_prefs_pair_beside_a_wallet_is_left_untouched_and_unread() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    // The names the deleted crate gave the pair: the wallet's path with one
    // trailing `.wallet` removed, then `.prefs.toml` and `.prefs.toml.hmac`.
    let dir = fix.base_path.parent().expect("a directory");
    let stem = fix
        .base_path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("a UTF-8 name")
        .trim_end_matches(".wallet")
        .to_owned();
    let body_path = dir.join(format!("{stem}.prefs.toml"));
    let tag_path = dir.join(format!("{stem}.prefs.toml.hmac"));
    let body = b"schema_version = 5\n\n[device]\ntor_binary_path = \"/opt/tor/tor\"\n".to_vec();
    let tag = vec![0xA5; 32];
    std::fs::write(&body_path, &body).expect("write the old body");
    std::fs::write(&tag_path, &tag).expect("write the old tag");
    // Every name in the directory that belongs to the pair or to a
    // quarantine of it (`….prefs.toml.tampered-<secs>`).
    let listing = || {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("list the directory")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|n| n.contains(".prefs.toml"))
            .collect();
        names.sort();
        names
    };
    let before = listing();

    let wallet = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("the wallet opens beside an old prefs pair")
    .into_wallet();
    wallet.close(&creds).await.expect("close");

    assert_eq!(std::fs::read(&body_path).expect("the body is there"), body);
    assert_eq!(std::fs::read(&tag_path).expect("the tag is there"), tag);
    assert_eq!(
        listing(),
        before,
        "nothing of the pair was renamed, added or removed"
    );
    assert!(
        !listing().iter().any(|n| n.contains("tampered")),
        "nothing was set aside"
    );
}

use shekyl_crypto_pq::wallet_envelope::WalletEnvelopeError;
use shekyl_engine_file::WalletFileError;

#[tokio::test(flavor = "multi_thread")]
async fn wallet_file_save_state_round_trip() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse battery staple";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let wallet = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    {
        let ledger_guard = wallet.ledger.state_copy();
        wallet
            .file()
            .save_state(wallet.state_wrap_key().as_bytes(), &ledger_guard.ledger)
            .map_err(crate::engine::error::PersistenceError::WalletFile)
            .expect("save_state");
    }
    wallet.close(&creds).await.expect("close");

    let opened = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen after trait save");
    assert!(matches!(opened, OpenedEngine::Loaded(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn password_rotate_preserves_state_wrap_key_bytes() {
    let fix = make_create_fixture();
    let p_old: &[u8] = b"old password";
    let p_new: &[u8] = b"new password";
    let creds_old = Credentials::password_only(p_old);
    let creds_new = Credentials::password_only(p_new);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds_old, &seed);
    let mut wallet =
        Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    let before = *wallet.state_wrap_key().as_bytes();
    wallet
        .change_password(&creds_old, &creds_new, None)
        .expect("rotate password");
    assert_eq!(
        before,
        *wallet.state_wrap_key().as_bytes(),
        "wrap_key_region_2 is unchanged when file_kek plaintext is unchanged"
    );
}

/// Design §2c / F-R3.8: open → save_state(k) ok → rotate ok → save_state(k_stale)
/// without re-derive must fail loud when keys-file bytes used for AAD drift.
#[tokio::test(flavor = "multi_thread")]
async fn stale_state_wrap_key_fails_after_rotate_without_rederive() {
    use shekyl_engine_file::paths::keys_path_from;

    let fix_a = make_create_fixture();
    let tmp_b = tempfile::tempdir().expect("tempdir");
    let base_b = tmp_b.path().join("other.wallet");
    let p_old: &[u8] = b"old password";
    let p_new: &[u8] = b"new password";
    let creds_old = Credentials::password_only(p_old);
    let creds_new = Credentials::password_only(p_new);
    let seed_a = fixed_seed();
    let seed_b = fixed_seed_other();

    let params_a = EngineCreateParams::for_test_full(&fix_a.base_path, &creds_old, &seed_a);
    let network = params_a.network;
    let mut wallet =
        Engine::<SoloSigner>::create(params_a, dummy_daemon()).expect("create wallet A");
    {
        let ledger_guard = wallet.ledger.state_copy();
        wallet
            .file()
            .save_state(wallet.state_wrap_key().as_bytes(), &ledger_guard.ledger)
            .map_err(crate::engine::error::PersistenceError::WalletFile)
            .expect("save before rotate");
    }

    let k_stale = state_wrap_key_from_bytes(wallet.state_wrap_key().as_bytes());

    wallet
        .change_password(&creds_old, &creds_new, None)
        .expect("rotate password");

    // Wallet B: different seed → different seed_block_tag in keys file.
    let params_b = EngineCreateParams::for_test_full(&base_b, &creds_old, &seed_b);
    Engine::<SoloSigner>::create(params_b, dummy_daemon())
        .expect("create wallet B")
        .close(&creds_old)
        .await
        .expect("close B");
    let foreign_keys = std::fs::read(keys_path_from(&base_b)).expect("read B keys file");

    // Orchestrator still holds k_stale; in-memory keys bytes drift to another wallet.
    wallet
        .file()
        .replace_keys_file_bytes_in_memory_for_tests(foreign_keys);

    let ledger_guard = wallet.ledger.state_copy();
    wallet
        .file()
        .save_state(k_stale.as_bytes(), &ledger_guard.ledger)
        .map_err(crate::engine::error::PersistenceError::WalletFile)
        .expect("save seals with stale key + mismatched keys-file AAD");
    drop(ledger_guard);
    drop(wallet);

    let err = Engine::<SoloSigner>::open_full(
        &fix_a.base_path,
        &creds_new,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect_err("reopen must reject state sealed with stale wrap key");
    assert_open_state_aead_failure(err);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_state_wrap_key_sealed_state_fails_on_reopen() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse battery staple";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    let wallet = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    let ledger_guard = wallet.ledger.state_copy();
    wallet
        .file()
        .save_state(wallet.state_wrap_key().as_bytes(), &ledger_guard.ledger)
        .map_err(crate::engine::error::PersistenceError::WalletFile)
        .expect("save baseline");
    drop(ledger_guard);

    let mut wrong_bytes = *wallet.state_wrap_key().as_bytes();
    wrong_bytes[0] ^= 0xFF;
    let wrong_key = state_wrap_key_from_bytes(&wrong_bytes);

    let ledger_guard = wallet.ledger.state_copy();
    wallet
        .file()
        .save_state(wrong_key.as_bytes(), &ledger_guard.ledger)
        .map_err(crate::engine::error::PersistenceError::WalletFile)
        .expect("save with wrong wrap key still seals");
    drop(ledger_guard);
    drop(wallet);

    let err = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect_err("reopen must reject state sealed with wrong wrap key");
    assert_open_state_aead_failure(err);
}

#[tokio::test(flavor = "multi_thread")]
async fn rederived_state_wrap_key_succeeds_after_rotate() {
    let fix = make_create_fixture();
    let p_old: &[u8] = b"old password";
    let p_new: &[u8] = b"new password";
    let creds_old = Credentials::password_only(p_old);
    let creds_new = Credentials::password_only(p_new);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds_old, &seed);
    let network = params.network;
    let mut wallet =
        Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create FULL wallet");
    wallet
        .change_password(&creds_old, &creds_new, None)
        .expect("rotate password");
    wallet.close(&creds_new).await.expect("close after rotate");

    let wallet = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds_new,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("reopen after rotate")
    .into_wallet();
    let ledger_guard = wallet.ledger.state_copy();
    wallet
        .file()
        .save_state(wallet.state_wrap_key().as_bytes(), &ledger_guard.ledger)
        .map_err(crate::engine::error::PersistenceError::WalletFile)
        .expect("save with re-derived wrap key");
}

#[tokio::test(flavor = "multi_thread")]
async fn open_does_not_retain_file_kek() {
    let fix = make_create_fixture();
    let password: &[u8] = b"correct horse";
    let creds = Credentials::password_only(password);
    let seed = fixed_seed();

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create FULL wallet")
        .close(&creds)
        .await
        .expect("close after create");

    let wallet = Engine::<SoloSigner>::open_full(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
    )
    .expect("open_full")
    .into_wallet();
    assert!(
        wallet.file().opened_keys().file_kek.iter().all(|&b| b == 0),
        "file_kek must be zeroized after open ritual"
    );
    assert_ne!(
        wallet.state_wrap_key().as_bytes(),
        &[0u8; 32],
        "session must hold derived wrap_key_region_2"
    );
}

#[test]
fn panic_hook_does_not_leak_state_wrap_key() {
    use std::sync::{Arc, Mutex};

    use super::super::sealing_keys::StateWrapKey;
    use shekyl_crypto_pq::wallet_envelope::FILE_KEK_BYTES;
    use zeroize::Zeroizing;

    let marker = [0x42u8; FILE_KEK_BYTES];
    let key = StateWrapKey::from_region2_key(Zeroizing::new(marker));
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_hook = Arc::clone(&captured);
    let previous = std::panic::take_hook();
    struct RestorePanicHook(Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync + 'static>);
    impl Drop for RestorePanicHook {
        fn drop(&mut self) {
            std::panic::set_hook(std::mem::replace(&mut self.0, Box::new(|_| {})));
        }
    }
    let _restore = RestorePanicHook(previous);
    std::panic::set_hook(Box::new(move |info| {
        captured_hook
            .lock()
            .expect("panic capture lock")
            .push_str(&info.to_string());
    }));

    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _hold = &key;
        panic!("forced persistence test panic");
    }));
    assert!(payload.is_err());

    let text = captured.lock().expect("panic capture lock");
    assert!(
        text.contains("forced persistence test panic"),
        "sanity: panic message present"
    );
    for chunk in marker.chunks(4) {
        let needle = chunk.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert!(
            !text.contains(&needle),
            "panic output leaked key bytes as hex: {text}"
        );
    }
}

/// Sanity-check that `for_test_full` produces a `EngineCreateParams`
/// callable through `Engine::create` without surprises. Functionally
/// covered by `create_full_then_open_full_round_trips_state`; this
/// case is the smaller, focused regression for the helper itself.
#[test]
fn for_test_full_helper_produces_creatable_params() {
    let fix = make_create_fixture();
    let password: &[u8] = b"hunter2";
    let creds = Credentials::password_only(password);
    let seed = [0xAAu8; SEED_BYTES];

    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    // Field assertions: pinned defaults from the helper.
    assert_eq!(params.network, Network::Stagenet);
    assert_eq!(params.creation_timestamp, 0);
    assert_eq!(params.restore_height_hint, 0);
    match params.capability {
        CapabilityInput::Full { seed: carried } => assert_eq!(carried, &seed),
    }
    // KDF profile is the minimum-wall-clock fast variant.
    let _: KdfParams = params.kdf;
}

/// A stake saved and not funded is taken up again by the next open: its
/// persona is derived although the wallet is not a staker yet, so it can
/// gather, be confirmed and be cancelled (SL-D11, SL-D19). Once it is
/// cancelled the wallet opens as the plain one it was.
/// Red edit: answer `None` from `unfunded_stake_intent`.
#[tokio::test(flavor = "multi_thread")]
async fn an_unfunded_stake_is_taken_up_at_the_next_open() {
    use crate::engine::test_support::{edit_pending, PendingFixtureBlock as _};
    use shekyl_engine_state::{PlannedPosture, UnfundedStake};

    let fix = make_create_fixture();
    let creds = Credentials::password_only(b"correct horse");
    let seed = fixed_seed();
    let params = EngineCreateParams::for_test_full(&fix.base_path, &creds, &seed);
    let network = params.network;
    Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("create")
        .close(&creds)
        .await
        .expect("close after create");
    let open = || {
        Engine::<SoloSigner>::open_full(
            &fix.base_path,
            &creds,
            network,
            dummy_daemon(),
            SafetyOverrides::none(),
        )
        .expect("open")
        .into_wallet()
    };

    let first = Engine::<SoloSigner>::open_full_with_stake_intent(
        &fix.base_path,
        &creds,
        network,
        dummy_daemon(),
        SafetyOverrides::none(),
        0,
    )
    .expect("the first stake's open")
    .into_wallet();
    let slot = shekyl_types::PSlot::from_raw(0);
    let (stake, services) = first.stake_parts().await.expect("a stake engine");
    let persona = stake.persona_canonical_id(slot).await.expect("held");
    drop((stake, services));
    edit_pending(&first, |block| {
        block.put_unfunded(UnfundedStake {
            p_slot: slot,
            persona,
            posture: PlannedPosture::Market { shard_ids: vec![4] },
            amount: shekyl_units::AtomicUnits::from_raw(9),
            admissible_from: None,
        });
    })
    .await;
    first.close(&creds).await.expect("close with a stake open");

    let next = open();
    assert!(
        !next.ledger_copy().staking.staking_enabled,
        "not a staker yet"
    );
    let (stake, services) = next.stake_parts().await.expect("the stake is taken up");
    assert_eq!(
        stake.persona_canonical_id(slot).await.expect("held"),
        persona
    );
    drop((stake, services));
    // The cancel, as the stake lifecycle's owner writes it: the stake
    // leaves and its ending is written.
    let ended = edit_pending(&next, |block| {
        use shekyl_engine_state::pending_post_block::{OutcomeKind, RecordKind, StakingOutcome};
        block.parts(|parts| {
            let taken = parts
                .unfunded
                .take_if(|stake| stake.persona == persona)
                .is_some();
            if taken {
                parts.outcomes.push(StakingOutcome {
                    kind: RecordKind::Post,
                    persona,
                    outcome: OutcomeKind::Cancelled,
                    at_height: shekyl_types::BlockHeight::from_raw(1),
                    sent: false,
                });
            }
            taken
        })
    })
    .await;
    assert!(ended, "the taken-up stake is the one saved");
    next.close(&creds).await.expect("close after the cancel");

    let plain = open();
    assert!(!plain.has_stake_engine(), "a plain wallet again");
    plain.close(&creds).await.expect("close");
}

/// A wallet with one stored send key, closed: the key's txid, the public
/// key it makes, and the store file's path.
async fn a_wallet_that_stored_a_key(
    base_path: &std::path::Path,
    seed: &[u8; SEED_BYTES],
) -> (shekyl_types::TxHash, [u8; 32], PathBuf) {
    let creds = Credentials::password_only(b"correct horse battery staple");
    let params = EngineCreateParams::for_test_full(base_path, &creds, seed);
    let created = Engine::<SoloSigner>::create(params, dummy_daemon()).expect("create");
    let txid = shekyl_types::TxHash::from_bytes([0x42; 32]);
    let key = shekyl_crypto_pq::TxKey::seeded([9; 32]);
    created
        .key
        .store_tx_key(txid, key.store())
        .await
        .expect("the key owner writes the key");
    created.close(&creds).await.expect("close");
    let path = shekyl_engine_file::paths::txkeys_path_from(base_path);
    assert!(path.exists(), "the first send wrote the file");
    (txid, key.public_bytes(), path)
}

/// A wallet restored from its seed opens the transaction-key file its
/// earlier self wrote and reads the key of an old send: the seal key,
/// derived from the seed and the network, is the file's binding (Rick,
/// 2026-12-29). The restore makes a new keys file, so a binding to the
/// keys file would refuse it. Red edit: bind the header and each record's
/// associated data to the keys file again, and the restore refuses the
/// leftover file.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_restored_from_its_seed_opens_its_old_tx_keys_file() {
    let seed = fixed_seed();
    let first = make_create_fixture();
    let (txid, public, old_path) = a_wallet_that_stored_a_key(&first.base_path, &seed).await;

    // The restore: a new wallet from the same seed, beside the old file.
    let restored_at = make_create_fixture();
    let new_path = shekyl_engine_file::paths::txkeys_path_from(&restored_at.base_path);
    std::fs::copy(&old_path, &new_path).expect("the old file beside the new wallet");
    let creds = Credentials::password_only(b"another password");
    let params = EngineCreateParams::for_test_full(&restored_at.base_path, &creds, &seed);
    let restored = Engine::<SoloSigner>::create(params, dummy_daemon())
        .expect("a restore keeps its own seed's file");

    assert_eq!(
        restored.key.stored_tx_public_key(txid).await,
        Some(public),
        "the restored wallet reads the old send's key"
    );
    let status = restored.tx_keys_status().await.expect("the owners answer");
    assert_eq!(status.state, crate::engine::TxKeysState::Present);
    assert_eq!(status.unprovable_count, 0);
}

/// A transaction-key file another seed wrote, found where a wallet is
/// created, refuses the create by name and is neither deleted nor renamed
/// (Rick, 2026-12-29); no wallet file is written. Red edit: delete the
/// leftover check in `create`, and the create succeeds over the file.
#[tokio::test(flavor = "multi_thread")]
async fn a_leftover_tx_keys_file_of_another_seed_refuses_the_create_and_stays() {
    let first = make_create_fixture();
    let (_, _, old_path) = a_wallet_that_stored_a_key(&first.base_path, &fixed_seed()).await;

    let other = make_create_fixture();
    let path = shekyl_engine_file::paths::txkeys_path_from(&other.base_path);
    std::fs::copy(&old_path, &path).expect("another seed's file where a wallet is made");
    let before = std::fs::read(&path).expect("read the leftover");
    let creds = Credentials::password_only(b"correct horse battery staple");
    let seed = fixed_seed_other();
    let params = EngineCreateParams::for_test_full(&other.base_path, &creds, &seed);
    let refused = Engine::<SoloSigner>::create(params, dummy_daemon()).err();

    assert!(
        matches!(refused, Some(OpenError::TxKeysLeftover { .. })),
        "expected TxKeysLeftover, got {refused:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("the leftover is still there"),
        before,
        "the leftover is untouched"
    );
    assert!(
        !shekyl_engine_file::paths::keys_path_from(&other.base_path).exists(),
        "a refused create wrote no keys file"
    );
}
