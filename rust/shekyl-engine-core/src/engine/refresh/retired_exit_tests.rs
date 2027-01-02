// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What a retired persona's release paid, in a wallet opened after the
//! retirement (`STAKE_LIFECYCLE.md` §6.0, "Retirement").
//!
//! Retiring a wallet's last persona ends its staking: the ledger lists no
//! bonded slot, and the next open starts no stake engine. The release that
//! persona sent paid the slot's exit keys, and those coins are the
//! wallet's. The open derives the exit keys of every slot in the probe-id
//! cache, a retired one included, so the scan still finds the release and
//! the collection still answers from what the exit keys hold.

use std::collections::BTreeMap;

use shekyl_engine_file::SafetyOverrides;
use shekyl_engine_state::pscan_cursor::PScanCursor;
use shekyl_engine_state::pscan_state::{PScanState, RetiredPersonaRecord};
use shekyl_types::{PSlot, SettlementEpoch};

use super::*;
use crate::engine::CollectUnstakedError;
use crate::StakeFacade;

const SLOT: u32 = 0;
const AMOUNTS: [u64; 2] = [600_000, 400_000];

/// A node that is never reached: the create and the open dial nothing.
fn absent_daemon() -> DaemonClient {
    DaemonClient::new(
        shekyl_rpc_transport::fake_owner::FakeOwner::absent(shekyl_network::Network::Regtest)
            .transport(),
    )
}

/// A persona retired after its release still collects what the release
/// paid its exit keys, in a wallet opened after the retirement (Rick,
/// 2027-01-01).
///
/// The wallet records slot 0's bond and closes. The scan's record of the
/// slot's retirement is then on disk, as the owner's order leaves it, and
/// the open's reconcile retires the slot in the ledger from that record:
/// no bonded slot, no stake engine. The chain the wallet then scans carries
/// the slot's release, three blocks below the tip. The scan holds the
/// release's two outputs under the slot, and the user's collection answers
/// from them: they have not matured.
///
/// The drain itself, sent and landed after a retirement and a restart, is
/// the exit-drain walk's
/// (`regtest_e2e_exit_drain::a_release_paying_the_exit_keys_is_found_and_drained_to_the_principal`).
///
/// Red edit: answer `NotStaker` whenever no stake engine runs
/// (`StakeFacade::collect_unstaked`). The collection then tells a wallet
/// holding a release's coins that it never staked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_personas_release_is_found_and_collected_after_a_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_path = tmp.path().join("wallet");
    let password: &[u8] = b"retired exit tests";
    let creds = Credentials::password_only(password);
    let params = EngineCreateParams::for_test_full(&base_path, &creds, &HYBRID_WALLET_SEED);
    let network = params.network;
    let engine = Engine::<SoloSigner>::create(params, absent_daemon()).expect("the wallet");
    engine
        .persist_bond_record(PSlot::from_raw(SLOT))
        .await
        .expect("the bond is recorded");
    let persona = engine
        .ledger
        .state_copy()
        .ledger
        .staking
        .persona_id_cache
        .get(&SLOT)
        .copied()
        .expect("the create derives the probe window's ids");
    engine.close(&creds).await.expect("the wallet closes");

    // The scan's record of the retirement, sealed as the owner's order
    // leaves it.
    {
        let (file, _outcome) = shekyl_engine_file::WalletFile::open(
            &base_path,
            password,
            network,
            SafetyOverrides::none(),
        )
        .expect("the wallet's file opens");
        let key = crate::engine::sealing_keys::state_wrap_key_from_wallet_file(&file);
        let state = PScanState::new(
            PScanCursor::genesis(),
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
            vec![RetiredPersonaRecord {
                p_slot: PSlot::from_raw(SLOT),
                p_canonical_id: persona,
                release_epoch: SettlementEpoch::from_raw(0),
                retired_epoch: SettlementEpoch::from_raw(30),
            }],
            BTreeMap::new(),
        );
        file.save_pscan_state(
            key.as_bytes(),
            &state.to_postcard_bytes().expect("the scan state encodes"),
        )
        .expect("the scan state is sealed");
    }

    let opened = Engine::<SoloSigner>::open_full(
        &base_path,
        &creds,
        network,
        absent_daemon(),
        SafetyOverrides::none(),
    )
    .expect("the wallet opens again")
    .into_wallet();
    let staking = opened.ledger.state_copy().ledger.staking;
    assert!(
        staking.bonded_slots.is_empty(),
        "the open retired the slot in the ledger: {:?}",
        staking.bonded_slots
    );
    assert!(
        !opened.has_stake_engine(),
        "a wallet whose last persona was retired runs no stake engine"
    );

    let (wallet_master, _blob) = account_from_seed(&HYBRID_WALLET_SEED, Network::Stagenet)
        .expect("the hybrid wallet's account");
    let (chain, first) = chain_carrying(
        6,
        2,
        &[release_paying_the_exit_keys(&wallet_master, SLOT, AMOUNTS)],
    );
    let mock = TestDaemon::with_seed_and_chain(derive_seed(&[0x52; 32], ROLE_DAEMON), chain);
    let arc = Arc::new(RwLock::new(opened.replace_daemon(mock)));
    refresh_to_tip(&arc).await;

    let held: Vec<(u32, u64, u64)> = arc
        .read()
        .await
        .ledger
        .state_copy()
        .ledger
        .ledger
        .exit_transfers()
        .iter()
        .map(|row| {
            (
                row.slot,
                row.details.global_output_index.to_raw(),
                row.details.amount().to_raw(),
            )
        })
        .collect();
    assert_eq!(
        held,
        [
            (SLOT, first[0], AMOUNTS[0]),
            (SLOT, first[0] + 1, AMOUNTS[1])
        ],
        "the retired slot's exit keys were derived at the open and found the release"
    );

    let answer = StakeFacade::collect_unstaked(arc.clone()).await;
    assert!(
        matches!(answer, Err(CollectUnstakedError::NothingSpendableYet)),
        "the collection answers from the release's outputs, three blocks old: {answer:?}"
    );
}
