// Copyright (c) 2026-2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Two stakes in the same epochs, one serving and one gone, judged by the
//! validator (Rick, 2026-12-31 and 2027-01-02; the alpha.13 acceptance
//! registration's amendment 42).
//!
//! Both stakes bond onto shard 0 and are market members through the epochs
//! under test. Stake A serves its onion long enough to publish it, then its
//! serving host shuts down, Tor first, and its wallet closes. Stake B serves
//! from its bond to the end. The mining daemon's producer reads each drawn
//! pair over the daemon's managed Tor, the transport production uses, so A's
//! draws go to an onion nobody answers and B's to one that does.
//!
//! The verdict is the validator's own: the settlement row each epoch's
//! slash pass wrote, read from the mining daemon's store after the daemon
//! has stopped, through the store's read function
//! ([`ChainStore::settlement_row`]) under the production floor. No RPC
//! carries the row. Each epoch under test, A's row is `Missed` with its
//! draws issued and none passed, and B's is `Served`. An absent row or a
//! `NonObservation` fails the test, for either stake.
//!
//! What a run of misses leads to is tested elsewhere and not run again
//! here: a full failure window of `Missed` rows is slashable
//! (`shekyl-archival-retention/tests/attestation_settlement_window.rs`,
//! `a_full_window_of_missed_epochs_slashes_and_two_of_three_clears`), and
//! on an admitted-bundle chain a persona that withholds one shard is
//! slashed at its eleventh miss while its served shard clears
//! (`shekyl-chain-ingest/src/archival_slash_tests.rs`,
//! `the_slash_chain_judges_each_row_on_one_record` and
//! `a_slash_waits_out_an_epoch_with_no_observation`).
//!
//! **Red edit:** in `shekyl-types` `SettlementOutcome::of`, settle a pair
//! with no pass as `Served`. The daemon then writes A's rows `Served`, and
//! the test fails on A's first epoch.

#![cfg(test)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use shekyl_chain_ingest::schedule::ChainRules;
use shekyl_chain_rules::{CappedEpoch, Claimable, EpochFloor, SettlementEpochBlocks};
use shekyl_chain_store::store::{ChainStore, Horizons};
use shekyl_rpc_client::{wire, Rpc};
use shekyl_rpc_types::kinds::NoParams;
use shekyl_types::archival::{SettlementOutcome, SettlementRow};
use shekyl_types::{BlockCount, BlockHeight, PCanonicalId, SettlementEpoch, ShardId};
use tokio::sync::RwLock;

use super::super::emission_source::fetch_emission_claim_source;
use super::super::pending::TxDestination;
use super::super::traits::DaemonEngine;
use super::super::{Engine, SoloSigner};
use super::{
    read_window_pace, serving_start_refused, shard, stake_persona_to_confirmed_bond, stake_wallet,
    transfer_to, FixtureStake, MarketWay, PersonaFunding, RegtestDaemon, RegtestSchedule,
};

type Wallet = Arc<RwLock<Engine<SoloSigner>>>;

const SEB: u64 = 2_000;
const REORG_CAP: u64 = 16;
const SCHEDULE: RegtestSchedule = RegtestSchedule {
    seb: SEB,
    reorg_cap: REORG_CAP,
};
const SHARD_ID: u64 = 0;
const SLOT: u32 = 0;
/// The epochs judged, from the first one both stakes can be drawn in.
const EPOCHS_UNDER_TEST: u64 = 3;
/// Blocks a bond needs to confirm before its epoch ends.
const BOND_ROOM: u64 = 48;
/// Above the bond floor and the bond fee.
const FUNDING_CUSHION: u64 = 12_000_000_000;
/// How long the daemon's managed Tor may take to become usable, and a
/// serving host's own start.
const TOR_READY: Duration = Duration::from_secs(300);
/// A serving host's launch standoff and its start.
const SERVING_PINNED: Duration =
    super::super::stake_timing::DEFAULT_SERVING_LAUNCH_WINDOW.saturating_add(TOR_READY);
/// Time for an onion's descriptor to reach the directories.
const DESCRIPTOR_SETTLE: Duration = Duration::from_secs(60);
/// How long the daemon may take to exit on its own stop.
const STOP_LIMIT: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread")]
#[ignore = "acceptance lane (run_live_daemon_gates.sh GATE_LANE=acceptance), about eighteen hours: five daemons on the pinned managed Tor over the public Tor network, two stakes through three settled epochs; needs SHEKYLD_BIN and SHEKYL_TEST_TOR_BINARY"]
async fn a_stopped_stake_misses_and_a_serving_stake_is_served() {
    // B's seed mines: its wallet fills the shard and funds A.
    let seed_b = [0x56u8; shekyl_crypto_pq::account::SEED_BYTES];
    let seed_a = [0x57u8; shekyl_crypto_pq::account::SEED_BYTES];
    let pace = read_window_pace(shekyl_economics::economic_params().daa_target_seconds);
    let w2 = SEB / shekyl_archival_retention::constants::W2_EPOCH_DIVISOR;
    let slot = super::super::stake_engine::PSlot::from_raw(SLOT);
    let holdings = shekyl_archival_retention::HoldingsDescriptor {
        kind: shekyl_archival_retention::HoldingsKind::ShardSetCompact,
        shard_ids: shekyl_archival_retention::ShardSet::new(vec![SHARD_ID])
            .expect("one-shard holdings"),
    };

    let tor = RegtestDaemon::live_tor_binary();
    let (mut daemon, _relays) =
        RegtestDaemon::start_tor_mesh(&seed_b, Some(SCHEDULE), tor.clone()).await;
    SCHEDULE.arm();

    // Both wallets open before the fill: each must scan it, and A's body
    // store must hold the shard for its bond, before the retention prune
    // discards the shard's bodies (the shard helpers' docs).
    let wallet_b = stake_wallet(daemon.wallet_rpc(), &seed_b, slot).await;
    let wallet_a = stake_wallet(daemon.wallet_rpc(), &seed_a, slot).await;
    let seal_b =
        shekyl_engine_file::paths::pscan_state_path_from(&wallet_b.1.path().join("wallet"));
    let seal_a =
        shekyl_engine_file::paths::pscan_state_path_from(&wallet_a.1.path().join("wallet"));
    let closed = shard::close_shard(
        &daemon,
        &wallet_b.0,
        &wallet_b.2,
        &seal_b,
        ShardId::from_raw(SHARD_ID),
        SCHEDULE,
    )
    .await;
    super::refresh(&wallet_a.0).await;
    super::pscan_until(&wallet_a.0, &seal_a, "stake A's scan of the fill", |s| {
        s.synced_height().to_raw() > closed.close_height
    })
    .await;
    shard::fill_closed_shard(&daemon, &wallet_b.0, &closed).await;
    shard::fill_closed_shard(&daemon, &wallet_a.0, &closed).await;
    let priced = shard::price_closed_shard(&daemon, &closed, SCHEDULE).await;
    eprintln!(
        "shard {SHARD_ID} closed at {} and priced by epoch {} (pass at {})",
        priced.close_height, priced.priced_by_epoch, priced.pass_height
    );

    // A's funding comes from B: the chain's coinbases pay B's seed only.
    // Twice the stake's needs, at today's fee, which only falls as the
    // chain grows (the stake fixture's own estimate).
    let bond_fee = wallet_b
        .0
        .read()
        .await
        .daemon()
        .get_fee_estimates()
        .await
        .expect("daemon fee estimates")
        .standard
        .calculate_fee_from_weight(shekyl_wire::transaction::TX_WEIGHT_LIMIT);
    let floor = shekyl_archival_retention::bond_floor(
        &holdings,
        shekyl_archival_retention::archival_params(),
    );
    let needs = floor + bond_fee + FUNDING_CUSHION;
    transfer_to(
        &daemon,
        &wallet_b.0,
        TxDestination::Address(wallet_a.2.clone()),
        shekyl_units::AtomicUnits::from_raw(2 * needs + FUNDING_CUSHION),
        10,
        24,
    )
    .await;

    // Every drawn block from the next epoch on gets a read window.
    leave_bond_room(&daemon).await;
    let first_bond_epoch = daemon.height().await / SEB;
    daemon.watch_draws((first_bond_epoch + 1) * SEB..u64::MAX, w2, pace);

    // Stake A: bonded, serving long enough to publish its onion, then gone.
    let stake_a = stake_persona_to_confirmed_bond(
        &daemon,
        &seed_a,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Market {
            way: MarketWay::Named,
            holdings: holdings.clone(),
        },
        Some(wallet_a),
    )
    .await;
    let persona_a = stake_a.persona_id;
    let join_a = join_epoch(&daemon, persona_a).await;
    let sockets_a = super::super::test_support::TestServing::new();
    let serving_a = start_serving(&daemon, &stake_a.arc, &tor, &sockets_a).await;
    daemon.await_tor_usable(TOR_READY).await;
    tokio::time::sleep(DESCRIPTOR_SETTLE).await;
    eprintln!("stake A serves: {:?}", serving_a.posture());
    // Tor stops before the listener (the handle's shutdown). A Tor not
    // proven gone would refuse B's host below: one host a process.
    serving_a.shutdown().await;
    close_wallet(stake_a.arc).await;
    drop(stake_a._tmp);
    eprintln!("stake A's serving host is down and its wallet closed (bond joined epoch {join_a})");

    // Stake B: bonded and serving through every epoch under test.
    leave_bond_room(&daemon).await;
    let stake_b = stake_persona_to_confirmed_bond(
        &daemon,
        &seed_b,
        SLOT,
        PersonaFunding::Live {
            cushion: FUNDING_CUSHION,
        },
        FixtureStake::Market {
            way: MarketWay::Named,
            holdings,
        },
        Some(wallet_b),
    )
    .await;
    let persona_b = stake_b.persona_id;
    let join_b = join_epoch(&daemon, persona_b).await;
    let sockets_b = super::super::test_support::TestServing::new();
    let serving_b = start_serving(&daemon, &stake_b.arc, &tor, &sockets_b).await;
    daemon.await_tor_usable(TOR_READY).await;
    tokio::time::sleep(DESCRIPTOR_SETTLE).await;

    // A bond joined in `J` is drawn from `J + 1` (the onset stagger).
    let first = join_a.max(join_b) + 1;
    let epochs: Vec<u64> = (first..first + EPOCHS_UNDER_TEST).collect();
    let height = daemon.height().await;
    assert!(
        height <= first * SEB,
        "B must serve before epoch {first} begins at {}; the tip is {height}",
        first * SEB
    );
    eprintln!(
        "A joined epoch {join_a}, B joined epoch {join_b}; epochs under test {epochs:?}; B \
         serves: {:?}",
        serving_b.posture()
    );
    daemon.watch_draws(first * SEB..(first + EPOCHS_UNDER_TEST) * SEB, w2, pace);

    // Epoch `E` settles at the last block of `E + 1`.
    let settled_through = (first + EPOCHS_UNDER_TEST + 1) * SEB;
    let height = daemon.height().await;
    daemon.generate_blocks(settled_through - height).await;
    let height = daemon.height().await;
    assert!(
        height >= settled_through,
        "the chain holds {height} blocks; the last epoch under test settles at block {}",
        settled_through - 1
    );
    if let Some(refused) = serving_start_refused(&stake_b.arc).await {
        daemon.panic_with_log("stake B's serving host fell over", format!("{refused:?}"));
    }
    eprintln!(
        "mined through {height}; B serves: {:?}",
        serving_b.posture()
    );

    // The validator's verdict, from its store, once it has stopped.
    daemon.stop_on_its_own_stop().await;
    let rows = daemon.settlement_rows(
        &[persona_a, persona_b],
        ShardId::from_raw(SHARD_ID),
        &epochs,
    );
    for (epoch, [a, b]) in &rows {
        eprintln!("epoch {epoch}: A {a:?}; B {b:?}");
    }
    for (epoch, [a, b]) in rows {
        let a = a.unwrap_or_else(|| panic!("epoch {epoch}: stake A has no settlement row"));
        assert_eq!(
            a.outcome(),
            SettlementOutcome::Missed,
            "epoch {epoch}: stake A, whose onion is gone, settled {a:?}"
        );
        assert!(
            a.issued() >= 3,
            "epoch {epoch}: stake A's miss must be an observation: {a:?}"
        );
        assert_eq!(
            a.passes(),
            0,
            "epoch {epoch}: nobody answers A's onion: {a:?}"
        );
        let b = b.unwrap_or_else(|| panic!("epoch {epoch}: stake B has no settlement row"));
        assert_eq!(
            b.outcome(),
            SettlementOutcome::Served,
            "epoch {epoch}: stake B, serving, settled {b:?}"
        );
    }
    drop(serving_b);
    drop(stake_b);
}

/// Mine into the next epoch when the tip's epoch has too little room left
/// for a bond to confirm in it.
async fn leave_bond_room(daemon: &RegtestDaemon) {
    let into_epoch = daemon.height().await % SEB;
    if SEB - into_epoch < BOND_ROOM {
        daemon.generate_blocks(SEB - into_epoch).await;
    }
}

/// The epoch the persona's bond joined, from the daemon's own record.
async fn join_epoch(daemon: &RegtestDaemon, persona: PCanonicalId) -> u64 {
    fetch_emission_claim_source(&daemon.rpc, &persona.to_bytes())
        .await
        .expect("claim-source fetch after the bond")
        .bond
        .expect("the confirmed bond has a daemon-side record")
        .join_settlement_epoch
}

/// Start the staker's serving host as the wallet server does, and wait for
/// it to pin its serve set.
async fn start_serving(
    daemon: &RegtestDaemon,
    wallet: &Wallet,
    tor: &std::path::Path,
    sockets: &super::super::test_support::TestServing,
) -> super::super::stake_engine::serving::ServingHandle {
    let options = crate::ServingOptions::new(
        crate::TorFile::from_option(Some(tor.to_path_buf())).expect("the pinned Tor is a file"),
        sockets.place(),
    );
    let serving = Engine::start_serving_if_staker(wallet.clone(), &options)
        .await
        .unwrap_or_else(|e| daemon.panic_with_log("start_serving_if_staker", format!("{e:?}")))
        .expect("a staker with a confirmed bond starts a serving host");
    let limit = Instant::now() + SERVING_PINNED;
    while serving.posture().is_none() {
        if let Some(refused) = serving_start_refused(wallet).await {
            daemon.panic_with_log("the serving host refused its start", format!("{refused:?}"));
        }
        assert!(
            Instant::now() < limit,
            "the serving host did not pin its serve set within {SERVING_PINNED:?}"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    serving
}

/// Close a wallet the walk holds the one handle to.
async fn close_wallet(wallet: Wallet) {
    let creds = super::super::lifecycle::Credentials::password_only(b"pr4-staker");
    let Ok(lock) = Arc::try_unwrap(wallet) else {
        panic!("the walk holds the wallet's one handle once its serving host is down")
    };
    lock.into_inner()
        .close(&creds)
        .await
        .expect("the wallet closes");
}

impl RegtestDaemon {
    /// Stop the node with its own stop (`daemon_stop`), as an operator
    /// does, and wait for the process to exit, so its store is closed and
    /// whole. A node still running after [`STOP_LIMIT`] fails the test: a
    /// kill would leave a store nobody should read a verdict from.
    async fn stop_on_its_own_stop(&mut self) {
        // The reply is sent before the node goes; a transport error here
        // means it went first, which is the same outcome.
        drop(self.rpc.call::<wire::DaemonStop>(NoParams).await);
        let limit = Instant::now() + STOP_LIMIT;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    eprintln!("the daemon stopped on its own stop: {status}");
                    return;
                }
                Ok(None) if Instant::now() < limit => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(None) => self.panic_with_log(
                    "the daemon did not exit on its own stop",
                    format!("still running after {STOP_LIMIT:?}"),
                ),
                Err(e) => panic!("waiting for the stopped daemon: {e}"),
            }
        }
    }

    /// What each epoch settled for each persona on `shard`, read from this
    /// stopped node's chain store through its own read, under the floor a
    /// block connecting on its tip would read with. `None` is no row.
    fn settlement_rows<const N: usize>(
        &self,
        personas: &[PCanonicalId; N],
        shard: ShardId,
        epochs: &[u64],
    ) -> Vec<(u64, [Option<SettlementRow>; N])> {
        let levers = self
            .schedule
            .expect("the walk's daemon runs a levered schedule");
        let capped = CappedEpoch::new(
            SettlementEpochBlocks::new(levers.seb).expect("a schedule's epoch is non-zero"),
            BlockCount::from_raw(levers.reorg_cap),
        )
        .expect("the daemon ran this pair");
        let rules = ChainRules::new(
            shekyl_network::Network::Regtest,
            Some(std::num::NonZeroU128::MIN),
            capped,
        )
        .expect("regtest admits its levers");
        let horizons = Horizons::under(&rules.in_force(BlockHeight::ZERO))
            .expect("the store horizons of the daemon's schedule");
        let path = self
            .chain_dir
            .join(shekyl_daemon_config::marker::CHAIN_STORE_FILE);
        let store = ChainStore::open_read_only(&path, horizons)
            .unwrap_or_else(|e| panic!("open the stopped daemon's store {}: {e}", path.display()));
        let snapshot = store.begin_read().expect("a read of the stopped store");
        let tip = snapshot
            .tip()
            .expect("the store's tip")
            .recorded
            .expect("the store recorded a chain")
            .height;
        let connecting = BlockHeight::from_raw(tip.to_raw() + 1);
        let floor = EpochFloor::<Claimable>::under(
            connecting,
            rules.in_force(connecting).settlement_schedule(),
        );
        epochs
            .iter()
            .map(|&epoch| {
                let rows = personas.each_ref().map(|persona| {
                    snapshot
                        .settlement_row(persona, shard, SettlementEpoch::from_raw(epoch), floor)
                        .unwrap_or_else(|e| panic!("epoch {epoch}'s row: {e}"))
                });
                (epoch, rows)
            })
            .collect()
    }
}
