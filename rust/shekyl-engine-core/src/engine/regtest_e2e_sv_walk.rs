// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The single-stake walk on real hosts, through `shekyl-wallet-rpc`
//! (`SINGLE_STAKE_ENTRY.md` §5, "The walk"; Rick, 2026-12-12).
//!
//! One wallet server, its daemon with one peer, the pinned Tor, and a
//! second Tor the wallet does not own. Every step is a call on the wallet
//! server's contract or a block mined on its daemon: no persona state is
//! made by hand, and no engine runs in this process for the staker. The
//! daemons run the production schedule, because the wallet server never
//! arms the regtest one.
//!
//! What "the wallet serves" means here is a read from outside: the shard
//! is fetched from the persona's onion through the second Tor by the
//! daemon's own fetch client, which checks the body against the chain's
//! rows and the receipt against the key the bond record carries.
//!
//! A `#[path]` child of the regtest harness. The production debug-macro
//! lint treats a file as test code only when the file itself carries this
//! attribute.
#![cfg(test)]

use std::net::SocketAddr;

use serde_json::Value;
use shekyl_crypto_pq::fn_dsa_hybrid::FnDsaHybridPublicKey;
use shekyl_p_loopback::{
    DiscardTxs, ExpectedShard, FetchError, FetchTarget, PFetchClient, RequestHeader,
    ServingEndpoint, VerifiedShard,
};
use shekyl_wire::{BondPostKind, Input};

use super::body_fill::expected_shard_from;
use super::wallet_server::{
    amount, create_wallet, fund, open, refresh, send, tail, RpcRefusal, WalletServer, PASSWORD,
};
use super::*;

use crate::engine::stake_timing::{DEFAULT_ENTRY_GAP, DEFAULT_SERVING_LAUNCH_WINDOW};

/// The walk's wallet, by name.
const WALLET: &str = "sv-walk";
/// The shard the walk closes and both personas serve.
const SHARD: u64 = 0;

/// `STAKE_AMOUNT_CANNOT_BOND` on the wire (`shekyl-wallet-contract`
/// `error.rs`): the amount cannot pay a bond and its fees, and the reply's
/// data names what can.
const STAKE_AMOUNT_CANNOT_BOND: i64 = -29546;
/// `STAKE_SCAN_BEHIND`: the persona scan has not reached the finality
/// horizon the bond's fill reads to.
const STAKE_SCAN_BEHIND: i64 = -29538;
/// `WALLET_NOT_SYNCED`, `SPEND_UNAVAILABLE_REBUILDING` and
/// `OUTPUT_NOT_YET_SPENDABLE`: the funding's build asks for blocks.
const FUNDING_NEEDS_BLOCKS: [i64; 3] = [-29110, -29111, -29112];

/// A due stake's reason while another persona serves, as `staking_info`
/// says it (`staking_outcomes.rs` `plan_wait`, `PlanWait::PredecessorServing`).
const PREDECESSOR_SERVING: &str = "Your stake is due, but another of your stakes is still \
     being served from this wallet. Only one is served at a time, so this one starts when that \
     one stops.";
/// The server's line when a plan that waited on another persona draws its
/// gap (`pscan/plan_tick.rs`), and the field that carries the draw.
const GAP_LINE: &str = "the persona that served has stopped; a due stake begins after";
const GAP_FIELD: &str = "gap=";
/// The server's lines for a stopped persona's exit and its funds' return
/// (`cadence/release.rs`).
const EXIT_SENT_LINE: &str = "staking: the stopped persona's exit was sent";
const FUNDS_BACK_LINE: &str = "staking: the stopped persona's funds were sent back";
/// The prefix of every line the persona's own Tor says through the server's
/// log (`serving/tor_config.rs`): the host has launched it.
const PERSONA_TOR_LINE: &str = "the staking service's Tor:";

/// One self-send of the fill, in atomic units: small, so the supply is one
/// matured coinbase a spend (`regtest_e2e_shard.rs`, the same figure).
const FILL_AMOUNT: u64 = 1_000_000;
/// Spends listed per fill block (`regtest_e2e_shard.rs`
/// `FILL_SPENDS_PER_BLOCK`, the same figure and reason).
const FILL_SPENDS_PER_BLOCK: u64 = 16;
/// Fill batches allowed beyond what the first batch's bytes predict.
const FILL_BATCH_MARGIN: u64 = 4;
/// Blocks mined in one round while a wait is a count of blocks.
const MINE_BATCH: u64 = 16;
/// Blocks mined in one round on the way to a due: small, so the due is
/// overshot by little (the reference-age walk's round).
const APPROACH_BATCH: u64 = 4;
/// Blocks allowed beyond a wait's own count before it is a failure.
const BLOCK_MARGIN: u64 = 64;
/// The pause after a round, for the server's legs to run on the new tip.
const ROUND_PAUSE: Duration = Duration::from_millis(1_500);

/// How long the second Tor may take to bootstrap.
const OUTSIDE_TOR_READY: Duration = Duration::from_secs(300);
/// How long the public Tor network may take to publish a persona's onion
/// once its host has launched (the reference-age walk's budget).
const ONION_BUDGET: Duration = Duration::from_secs(30 * 60);
/// How long the driver may take to send the post once the onion is up.
const SEND_AFTER_ONION: Duration = Duration::from_secs(5 * 60);
/// How often a due stake that names a wait is given one more block.
const AT_DUE_NUDGE: Duration = Duration::from_secs(30);
/// How long a read from outside may take to succeed against an onion the
/// wallet reads as up: the descriptor reaches the second Tor's directories
/// on its own time.
const FETCH_BUDGET: Duration = Duration::from_secs(10 * 60);
const FETCH_RETRY_PAUSE: Duration = Duration::from_secs(15);
/// How long the persona scan may take to reach a horizon the chain already
/// holds, with the chain standing still.
const SCAN_BUDGET: Duration = Duration::from_secs(10 * 60);
/// Passes of `collect_unstaked` before the pool must read empty.
const COLLECT_PASSES: usize = 8;

/// The blocks the persona scan trails the tip by: an unarmed process runs
/// the genesis reorg depth, and so does the wallet server.
fn scan_lag() -> u64 {
    shekyl_archival_retention::effective_archival_reorg_depth_blocks()
}

/// The time a persona's post may take from its due: the launch standoff's
/// whole window, the onion's publication, then the send.
fn posted_at_due_budget() -> Duration {
    DEFAULT_SERVING_LAUNCH_WINDOW
        .saturating_add(ONION_BUDGET)
        .saturating_add(SEND_AFTER_ONION)
}

/// A Tor the wallet does not own: the pinned binary, started by this test
/// with a SOCKS port and nothing else, on the public network. Reads through
/// it reach a persona's onion as any requester's do.
struct OutsideTor {
    child: Option<Child>,
    socks: SocketAddr,
    _dir: tempfile::TempDir,
}

impl OutsideTor {
    async fn start(binary: &Path) -> Self {
        let dir = tempfile::tempdir().expect("the outside Tor's directory");
        let socks = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
            l.local_addr().expect("the port's address")
        };
        let blank = dir.path().join("torrc");
        std::fs::write(&blank, b"").expect("an empty torrc");
        let log = dir.path().join("tor.log");
        let mut cmd = Command::new(binary);
        cmd.env_clear();
        // The bundle's libraries sit beside its binary.
        if let Some(beside) = binary.parent() {
            cmd.env("LD_LIBRARY_PATH", beside);
        }
        cmd.arg("-f")
            .arg(&blank)
            .arg("--defaults-torrc")
            .arg(&blank)
            .arg("--DataDirectory")
            .arg(dir.path().join("data"))
            .arg("--SocksPort")
            .arg(socks.to_string())
            .arg("--Log")
            .arg(format!("notice file {}", log.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = shekyl_spawn::spawn_lock::spawn(&mut cmd).expect("spawn the outside Tor");
        let mut tor = Self {
            child: Some(child),
            socks,
            _dir: dir,
        };
        let deadline = Instant::now() + OUTSIDE_TOR_READY;
        loop {
            let said = std::fs::read_to_string(&log).unwrap_or_default();
            if said.contains("Bootstrapped 100%") {
                return tor;
            }
            let exited = tor
                .child
                .as_mut()
                .and_then(|child| child.try_wait().expect("try_wait"));
            assert!(
                exited.is_none(),
                "the outside Tor exited before it bootstrapped ({exited:?}):\n{}",
                tail(&said)
            );
            assert!(
                Instant::now() < deadline,
                "the outside Tor did not bootstrap within {OUTSIDE_TOR_READY:?}: the public \
                 Tor network, and a rerun:\n{}",
                tail(&said)
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

impl Drop for OutsideTor {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}

/// A persona as a requester names it: its slot, and where and under which
/// key its shard is read.
#[derive(Clone)]
struct Persona {
    slot: u32,
    target: FetchTarget,
}

/// A bond post on the chain, with what its record carries for a requester.
struct PostedBond {
    height: u64,
    target: FetchTarget,
}

/// The walk's hosts.
struct Rig {
    seed: [u8; shekyl_crypto_pq::account::SEED_BYTES],
    daemon: RegtestDaemon,
    _partner: tip_gate::Partner,
    server: WalletServer,
    /// The chain as the daemon serves it to any client.
    chain: super::super::DaemonClient,
    outside: OutsideTor,
    fetcher: PFetchClient,
    address: String,
    _wallets: tempfile::TempDir,
    _logs: tempfile::TempDir,
}

impl Rig {
    async fn start(seed_byte: u8) -> Self {
        let seed = [seed_byte; shekyl_crypto_pq::account::SEED_BYTES];
        let tor = RegtestDaemon::live_tor_binary();
        // A persona's host starts only under a daemon that follows the
        // chain (§4.4), so the wallet's daemon has a peer.
        let (daemon, partner) = RegtestDaemon::start_for_seed_peered(&seed).await;
        let wallets = tempfile::tempdir().expect("wallet dir");
        let logs = tempfile::tempdir().expect("log dir");
        create_wallet(&daemon, wallets.path(), WALLET, &seed).await;
        let server = WalletServer::spawn_serving(wallets.path(), &daemon, &tor, logs.path(), "sv");
        open(&server, WALLET);
        let address = server.ok("get_primary_address", json!({}))["address"]
            .as_str()
            .expect("the primary address")
            .to_owned();
        let outside = OutsideTor::start(&tor).await;
        let fetcher = PFetchClient::new(outside.socks);
        let chain =
            super::super::DaemonClient::verifying(daemon.wallet_rpc(), regtest_expectation());
        Self {
            seed,
            daemon,
            _partner: partner,
            server,
            chain,
            outside,
            fetcher,
            address,
            _wallets: wallets,
            _logs: logs,
        }
    }

    fn fail(&self, what: &str) -> ! {
        panic!(
            "{what}\nstaking_info: {}\noperator_alarm: {}\nwallet server log tail:\n{}",
            self.server
                .call("staking_info", json!({}))
                .map_or_else(|e| format!("{e:?}"), |v| v.to_string()),
            self.server
                .call("operator_alarm", json!({}))
                .map_or_else(|e| format!("{e:?}"), |v| v.to_string()),
            tail(&self.server.log_text())
        )
    }

    /// Mine `blocks` and bring the wallet to the new tip.
    async fn round(&self, blocks: u64) {
        self.daemon.generate_blocks(blocks).await;
        refresh(&self.server);
        tokio::time::sleep(ROUND_PAUSE).await;
    }

    fn staking_info(&self) -> Value {
        self.server.ok("staking_info", json!({}))
    }

    /// The one stake in flight, if any. Two stakes are never in flight at
    /// once: the entry refuses a second while the first is.
    fn stake_in_flight(&self) -> Option<Value> {
        self.staking_info()["in_flight"]
            .as_array()
            .expect("in_flight is a list")
            .iter()
            .find(|entry| entry["kind"] == "stake")
            .cloned()
    }

    /// How many confirmed live bonds the wallet's scan holds: its confirmed
    /// bonded principal, in bond floors.
    ///
    /// `get_staked_outputs` cannot say this. It lists what the persona scan
    /// holds, and a persona's funding is there, confirmed, before its bond
    /// is posted.
    fn bonds_confirmed(&self) -> u64 {
        let info = self.staking_info();
        amount(&info["balance"], "bonded_principal_confirmed")
            / shekyl_archival_retention::archival_params().bond_floor_atomic
    }

    /// Whether the stake the walk is following has been matched: it is no
    /// longer in flight and no bond principal is pending.
    fn stake_matched(&self) -> bool {
        let info = self.staking_info();
        self.stake_in_flight().is_none()
            && amount(&info["balance"], "bonded_principal_pending") == 0
    }

    /// The persona at `slot`, from the walk's own seed: where a requester
    /// would look for it before its bond says so.
    fn persona_from_seed(&self, slot: u32) -> Persona {
        use shekyl_crypto_pq::account::{normalize_seed, Network};
        use shekyl_crypto_pq::archival_p::{derive_archival_p_keys, derive_p_onion_keypair};
        let master = normalize_seed(&self.seed);
        let verifying_key = derive_archival_p_keys(&master, Network::Regtest, slot)
            .expect("derive the persona's keys")
            .receipt_sign_pk;
        let endpoint = derive_p_onion_keypair(&master, Network::Regtest, slot).public_key();
        Persona {
            slot,
            target: FetchTarget {
                endpoint: ServingEndpoint::from_record_bytes(endpoint),
                verifying_key,
            },
        }
    }

    /// Every bond post the chain holds in `from..=tip`, each with the
    /// endpoint and the receipt key its record carries.
    async fn bonds_posted(&self, from: u64) -> Vec<PostedBond> {
        let tip = self.daemon.height().await - 1;
        let mut posted = Vec::new();
        for height in from..=tip {
            let block = self
                .chain
                .fetch_scannable_block(usize::try_from(height).expect("fits"))
                .await
                .expect("the chain's block");
            for tx in &block.transactions {
                for input in &tx.tx().prefix.inputs {
                    let Input::BondPost(post) = input else {
                        continue;
                    };
                    let BondPostKind::JoinMarket {
                        receipt_sign_pk,
                        endpoint,
                        ..
                    } = &post.kind
                    else {
                        continue;
                    };
                    let verifying_key = FnDsaHybridPublicKey::from_receipt_sign_pk(receipt_sign_pk)
                        .expect("consensus admitted the record's receipt key");
                    posted.push(PostedBond {
                        height,
                        target: FetchTarget {
                            endpoint: ServingEndpoint::from_record_bytes(*endpoint),
                            verifying_key,
                        },
                    });
                }
            }
        }
        posted
    }

    /// The bond post in `from..=tip` whose record names `persona`'s onion.
    async fn bond_of(&self, persona: &Persona, from: u64) -> Option<PostedBond> {
        self.bonds_posted(from)
            .await
            .into_iter()
            .find(|post| post.target.endpoint == persona.target.endpoint)
    }

    /// One read of `expected` from `target` through the outside Tor,
    /// anchored where a requester anchors: the pass depth below the tip.
    async fn read(
        &self,
        target: &FetchTarget,
        expected: &ExpectedShard,
    ) -> Result<VerifiedShard, FetchError> {
        let depth = shekyl_archival_retention::PASS_ANCHOR_DEPTH_BLOCKS;
        let top = BlockHeight::from_raw(self.daemon.height().await - 1);
        let anchor = top
            .checked_sub_count(depth)
            .expect("the chain is past the anchor depth");
        let anchor_hash = self
            .chain
            .fetch_scannable_block(usize::try_from(anchor.to_raw()).expect("fits"))
            .await
            .expect("the anchor block")
            .block
            .hash();
        let header = RequestHeader::fresh(anchor, anchor_hash).expect("entropy for the nonce");
        self.fetcher
            .fetch(target, &header, expected, Arc::new(DiscardTxs))
            .await
    }

    /// `target` serves `expected`: a read from outside returns the shard,
    /// its body checked against the chain's rows and its receipt against
    /// the target's key. A read that did not complete is tried again, since
    /// the onion's descriptor reaches the outside Tor on its own time; an
    /// answer that is not the shard fails at once.
    async fn serves(&self, who: &str, target: &FetchTarget, expected: &ExpectedShard) {
        let deadline = Instant::now() + FETCH_BUDGET;
        loop {
            match self.read(target, expected).await {
                Ok(served) => {
                    assert_eq!(served.shard_id(), ShardId::from_raw(SHARD));
                    eprintln!(
                        "{who} served shard {SHARD} at {} to a read from outside",
                        target.endpoint.onion_address()
                    );
                    return;
                }
                Err(
                    e @ (FetchError::Stall(_) | FetchError::Rejected | FetchError::Unavailable),
                ) => {
                    if Instant::now() >= deadline {
                        self.fail(&format!(
                            "{who} did not serve shard {SHARD} to a read from outside within \
                             {FETCH_BUDGET:?}; the last read: {e}"
                        ));
                    }
                    eprintln!("{who}: a read from outside did not complete ({e}); again");
                    tokio::time::sleep(FETCH_RETRY_PAUSE).await;
                }
                Err(e) => self.fail(&format!(
                    "{who} answered a read of shard {SHARD} from outside with {e}"
                )),
            }
        }
    }

    /// `target`'s onion does not answer: a read from outside completes no
    /// exchange. Any answer at all, a refusal included, is an onion that is
    /// up.
    async fn does_not_answer(&self, who: &str, target: &FetchTarget, expected: &ExpectedShard) {
        match self.read(target, expected).await {
            Err(FetchError::Stall(_)) => {}
            Ok(_) => self.fail(&format!("{who}'s onion served a read from outside")),
            Err(e) => self.fail(&format!("{who}'s onion answered a read from outside ({e})")),
        }
    }
}

/// The draw a gap line carries, from the server's log after `from` bytes.
/// `None` when no such line is there yet, or its field is not a count.
fn gap_drawn(log: &str, from: usize) -> Option<u64> {
    let line = log
        .get(from..)?
        .lines()
        .find(|line| line.contains(GAP_LINE))?;
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(GAP_FIELD))
        .and_then(|count| count.parse().ok())
}

#[test]
fn a_gap_line_gives_its_draw_and_nothing_else_does() {
    let line = format!("2026-12-12T00:00:00Z  INFO shekyl: staking: {GAP_LINE} its gap gap=417");
    assert_eq!(gap_drawn(&line, 0), Some(417));
    assert_eq!(gap_drawn(&line, line.len()), None);
    assert_eq!(gap_drawn("a due stake was not signed gap=3", 0), None);
    assert_eq!(gap_drawn(&format!("{GAP_LINE} its gap gap=many"), 0), None);
    assert_eq!(gap_drawn(&line, line.len() + 1), None);
}

/// Close shard [`SHARD`] with ordinary sends through the wallet server, and
/// mine until the daemon lists it final. Returns the block that closed it.
///
/// The RPC-driven sibling of `shard::close_shard`: the same spends, the
/// same batch, the same exit (the daemon's own listing). The wallet's byte
/// count is not kept here, because a send's reply carries no bytes: the
/// daemon's cumulative archival length says when the shard's end is passed.
async fn close_shard_over_rpc(rig: &Rig) -> u64 {
    let end = shekyl_types::archival::SHARD_LENGTH
        .to_raw()
        .checked_mul(SHARD + 1)
        .expect("the shard's end fits");
    let archival_at_tip = || async {
        let tip = rig.daemon.height().await - 1;
        rig.chain
            .fetch_scannable_block(usize::try_from(tip).expect("fits"))
            .await
            .expect("the tip block")
            .archival_cumulative
            .to_raw()
    };
    fund(&rig.daemon, &rig.server, FILL_AMOUNT).await;
    let started = Instant::now();
    let mut batches = 0u64;
    let mut allowed: Option<u64> = None;
    while archival_at_tip().await < end {
        if let Some(allowed) = allowed {
            assert!(
                batches < allowed,
                "shard {SHARD} is not closed after {batches} fill batches"
            );
        }
        let before = archival_at_tip().await;
        for _ in 0..FILL_SPENDS_PER_BLOCK {
            send(&rig.daemon, &rig.server, &rig.address, FILL_AMOUNT).await;
        }
        mine_until_pool_drains(&rig.daemon, "a shard-fill batch", 1).await;
        refresh(&rig.server);
        batches += 1;
        let added = archival_at_tip().await - before;
        assert!(added > 0, "a batch of wallet spends carries archival good");
        allowed.get_or_insert(end.div_ceil(added) + FILL_BATCH_MARGIN);
        if batches.is_multiple_of(4) {
            eprintln!(
                "shard fill: {batches} batches, {}/{end} archival bytes, {:?} elapsed",
                before + added,
                started.elapsed()
            );
        }
    }
    // Final: the reorg cap past the close, by the daemon's own listing.
    let mut mined = 0u64;
    let close = loop {
        let coverage = rig.daemon.shard_coverage().await;
        if let Some(row) = coverage.shard.iter().find(|row| row.id.0 == SHARD) {
            break row.freeze_height.0;
        }
        assert!(
            mined < scan_lag() + BLOCK_MARGIN,
            "shard {SHARD} is closed and the daemon does not list it final {mined} blocks on"
        );
        rig.daemon.generate_blocks(MINE_BATCH).await;
        mined += MINE_BATCH;
    };
    refresh(&rig.server);
    eprintln!(
        "shard {SHARD} closed at {close} and final ({batches} batches, {:?})",
        started.elapsed()
    );
    close
}

/// `stake` through the wallet server, as an operator who has read the
/// foundation posture's terms: the amount is what the entry itself says a
/// bond and its fees need. Returns the slot the entry took.
async fn stake(rig: &Rig) -> u32 {
    let request = |amount: &str| {
        json!({
            "amount": amount,
            "password": PASSWORD,
            "posture": "support_complete_tree",
            "acknowledge_non_earning_unbounded": true,
        })
    };
    let required = match rig.server.call("stake", request("1")) {
        Err(RpcRefusal {
            code: STAKE_AMOUNT_CANNOT_BOND,
            data: Some(data),
            ..
        }) => amount(&data, "required"),
        other => rig.fail(&format!(
            "one atomic unit cannot bond, and the entry says what can: {other:?}"
        )),
    };
    fund(&rig.daemon, &rig.server, required).await;
    let scan_deadline = Instant::now() + SCAN_BUDGET;
    let mut mined = 0u64;
    loop {
        match rig.server.call("stake", request(&required.to_string())) {
            Ok(staked) => {
                assert_eq!(staked["state"], "pending_dispatch", "{staked}");
                let slot = staked["slot"]
                    .as_u64()
                    .and_then(|slot| u32::try_from(slot).ok())
                    .unwrap_or_else(|| panic!("the entry names its slot: {staked}"));
                eprintln!("stake: slot {slot}, funded by {}", staked["funding_tx"]);
                return slot;
            }
            // The fill reads every final shard, and the persona scan says
            // which are final: it runs in the server, on a chain that
            // stands still while it does.
            Err(RpcRefusal {
                code: STAKE_SCAN_BEHIND,
                ..
            }) => {
                if Instant::now() >= scan_deadline {
                    rig.fail("the persona scan did not reach the finality horizon");
                }
                refresh(&rig.server);
                tokio::time::sleep(ROUND_PAUSE).await;
            }
            Err(RpcRefusal { code, .. }) if FUNDING_NEEDS_BLOCKS.contains(&code) => {
                assert!(
                    mined < scan_lag(),
                    "the stake's funding still asks for blocks {mined} blocks on"
                );
                rig.round(MINE_BATCH).await;
                mined += MINE_BATCH;
            }
            Err(other) => rig.fail(&format!("stake refused: {other:?}")),
        }
    }
}

/// From a stake's funding to its bond, for the persona at `slot`: the
/// funding is mined and found, the due arrives, the persona's host comes
/// up, the post goes out, and the wallet's scan matches it. Returns the
/// persona as its bond record names it.
///
/// `not_before` is the height below which the post must not go out: the
/// end of the gap after another persona's stop (SV-Q7).
async fn from_funding_to_bond(rig: &Rig, slot: u32, not_before: Option<u64>) -> Persona {
    let persona = rig.persona_from_seed(slot);
    let from = rig.daemon.height().await;
    let log_from = rig.server.log_text().len();
    mine_until_pool_drains(&rig.daemon, "the stake's funding", 1).await;

    // To the due. The funding is found a scan lag after it is mined, and
    // the due is drawn from it, inside the entry gap's window. The persona's
    // own Tor speaking, or a due stake's reason, says the due has arrived;
    // mining stops there, because a sign proves the post and reads the tip
    // again, and a chain that moves under every proof refuses each as a
    // race.
    let limit = scan_lag() + DEFAULT_ENTRY_GAP.0 .0 + BLOCK_MARGIN;
    let mut mined = 0u64;
    let sent = |entry: &Option<Value>| {
        entry
            .as_ref()
            .is_some_and(|entry| entry["state"] == "dispatched")
    };
    loop {
        let entry = rig.stake_in_flight();
        let at_due = entry
            .as_ref()
            .is_some_and(|entry| !entry["reason"].is_null())
            || rig
                .server
                .log_text()
                .get(log_from..)
                .is_some_and(|said| said.contains(PERSONA_TOR_LINE));
        if sent(&entry) || at_due || rig.stake_matched() {
            break;
        }
        if mined >= limit {
            rig.fail(&format!(
                "slot {slot}'s stake did not come due in {mined} blocks"
            ));
        }
        rig.round(APPROACH_BATCH).await;
        mined += APPROACH_BATCH;
    }
    let at_due = Instant::now();
    eprintln!(
        "slot {slot}: at its due, {mined} blocks after its funding (height {})",
        rig.daemon.height().await
    );
    let mut nudged = Instant::now();
    while !sent(&rig.stake_in_flight()) && !rig.stake_matched() {
        if at_due.elapsed() >= posted_at_due_budget() {
            rig.fail(&format!(
                "slot {slot}'s post did not go out within {:?} of its due: an onion the public \
                 Tor network never published is a rerun; an onion that was up with no send is \
                 the driver's",
                posted_at_due_budget()
            ));
        }
        // A due stake that names a wait may be waiting on the chain (its
        // funding's place in the tree, a node still catching up): one
        // block, now and then, and none while it names no wait, when the
        // host is coming up or the post is being proved.
        let waits = rig
            .stake_in_flight()
            .is_some_and(|entry| !entry["reason"].is_null());
        if waits && nudged.elapsed() >= AT_DUE_NUDGE {
            rig.daemon.generate_blocks(1).await;
            nudged = Instant::now();
        }
        refresh(&rig.server);
        tokio::time::sleep(ROUND_PAUSE).await;
    }
    let posted_at = rig.daemon.height().await;
    if let Some(not_before) = not_before {
        assert!(
            posted_at >= not_before,
            "slot {slot}'s post went out at height {posted_at}, inside the gap that ends at \
             {not_before}"
        );
    }
    eprintln!(
        "slot {slot}: its post went out {} s after its due",
        at_due.elapsed().as_secs()
    );

    // It lands and the wallet's scan matches it, a scan lag later.
    mine_until_pool_drains(&rig.daemon, "the bond post", 1).await;
    let mut mined = 0u64;
    while !rig.stake_matched() {
        if mined >= scan_lag() + BLOCK_MARGIN {
            rig.fail(&format!(
                "the wallet's scan did not match slot {slot}'s bond {mined} blocks after it"
            ));
        }
        rig.round(MINE_BATCH).await;
        mined += MINE_BATCH;
    }
    assert!(
        rig.bonds_confirmed() >= 1,
        "a stake that left flight with nothing pending is a confirmed bond: {}",
        rig.staking_info()
    );
    let Some(bond) = rig.bond_of(&persona, from).await else {
        rig.fail(&format!(
            "no bond post on the chain names slot {slot}'s onion, {}",
            persona.target.endpoint.onion_address()
        ))
    };
    eprintln!(
        "slot {slot}: bonded at height {}, serving at {}",
        bond.height,
        bond.target.endpoint.onion_address()
    );
    Persona {
        slot,
        target: bond.target,
    }
}

/// The alarm board's row for `condition`.
fn alarm_row(board: &Value, condition: &str) -> Value {
    board["conditions"]
        .as_array()
        .expect("conditions is a list")
        .iter()
        .find(|row| row["condition"] == condition)
        .unwrap_or_else(|| panic!("no row for {condition}: {board}"))
        .clone()
}

/// The claim leg evaluated the bonded persona and found nothing: both of
/// its rows read checked with no fault, no claim is in flight, and no
/// reward was received. A complete tree earns nothing, so that is the
/// whole of its claim.
async fn the_claim_leg_finds_nothing(rig: &Rig) {
    let checked = |board: &Value, condition: &str| {
        let row = alarm_row(board, condition);
        row["arming"].get("armed").is_some() && row["fault"].is_null()
    };
    let mut mined = 0u64;
    loop {
        let board = rig.server.ok("operator_alarm", json!({}));
        if checked(&board, "epoch-claim") && checked(&board, "claim-forfeiture") {
            break;
        }
        if mined >= BLOCK_MARGIN {
            rig.fail("the claim leg did not evaluate the bonded persona");
        }
        // The leg fires on a chain advance.
        rig.round(1).await;
        mined += 1;
    }
    let info = rig.staking_info();
    assert!(
        info["in_flight"]
            .as_array()
            .expect("in_flight is a list")
            .iter()
            .all(|entry| entry["kind"] != "claim"),
        "a complete tree has nothing to claim: {info}"
    );
    assert_eq!(
        amount(&info["balance"], "rewards_received_unspent"),
        0,
        "a complete tree earns nothing: {info}"
    );
}

/// What the serving walk leaves: both personas as their bonds name them,
/// and what shard [`SHARD`] holds.
struct Served {
    a: Persona,
    b: Persona,
    expected: ExpectedShard,
    /// The length of the server's log when A was stopped: what the wallet
    /// says of A's exit is after it.
    stopped_log_from: usize,
}

/// The serving walk, steps 1 to 11 of the ruling: stake, fund, due, onion,
/// post, serve, stake B, unstake A, A's onion drops, the gap, B comes up.
async fn serving_walk(rig: &Rig) -> Served {
    let close = close_shard_over_rpc(rig).await;
    let expected = expected_shard_from(&rig.chain, ShardId::from_raw(SHARD), close).await;

    // A: staked once, and everything after is the wallet's.
    let a = stake(rig).await;
    let a = from_funding_to_bond(rig, a, None).await;
    rig.serves("A", &a.target, &expected).await;
    the_claim_leg_finds_nothing(rig).await;

    // B, staked while A serves. Its due passes and it waits: the wallet
    // says why, A still serves, and B's onion is nowhere.
    let b_staked_at = rig.daemon.height().await;
    let b = stake(rig).await;
    assert_ne!(b, a.slot, "a second stake takes the next persona");
    let b_before_bond = rig.persona_from_seed(b);
    mine_until_pool_drains(&rig.daemon, "B's funding", 1).await;
    let limit = scan_lag() + DEFAULT_ENTRY_GAP.0 .0 + BLOCK_MARGIN;
    let mut mined = 0u64;
    loop {
        let entry = rig.stake_in_flight();
        match entry
            .as_ref()
            .map(|entry| (&entry["state"], &entry["reason"]))
        {
            Some((state, reason)) if state == "pending" && reason == PREDECESSOR_SERVING => break,
            Some((state, _)) if state == "pending" => {}
            _ => rig.fail("B's stake did not stay a plan while A serves"),
        }
        if mined >= limit {
            rig.fail(&format!(
                "B's stake did not come due and wait in {mined} blocks"
            ));
        }
        rig.round(APPROACH_BATCH).await;
        mined += APPROACH_BATCH;
    }
    eprintln!("B: due and waiting on A, {mined} blocks after its funding");
    rig.serves("A, while B waits,", &a.target, &expected).await;
    rig.does_not_answer("B, waiting,", &b_before_bond.target, &expected)
        .await;
    assert!(
        rig.bond_of(&b_before_bond, b_staked_at).await.is_none(),
        "B posted its bond while A serves"
    );

    // Unstake A: its onion drops before the reply, and stays down.
    let log_from = rig.server.log_text().len();
    let stopped_at = rig.daemon.height().await;
    let stopped = rig.server.ok("unstake", json!({}));
    assert_eq!(stopped["verdict"], "STOPPED", "{stopped}");
    assert_eq!(stopped["onion_down"], true, "{stopped}");
    rig.does_not_answer("A, stopped,", &a.target, &expected)
        .await;

    // The gap (SV-Q7): drawn at the first tick that sees A stopped, in
    // blocks from that tick's tip, which is at or past the stop.
    let mut mined = 0u64;
    let gap = loop {
        if let Some(gap) = gap_drawn(&rig.server.log_text(), log_from) {
            break gap;
        }
        if mined >= BLOCK_MARGIN {
            rig.fail("no gap was drawn for B after A's stop");
        }
        rig.round(1).await;
        mined += 1;
    };
    assert!(
        gap <= DEFAULT_ENTRY_GAP.0 .0,
        "the gap {gap} is outside its window"
    );
    let gap_ends = stopped_at + gap;
    eprintln!(
        "A stopped at height {stopped_at}; B's gap is {gap} blocks, so B begins no earlier than \
         {gap_ends}{}",
        if gap <= mined {
            " (a draw this short proves no wait: this run says nothing about the gap)"
        } else {
            ""
        }
    );
    let mut probed = false;
    while rig.daemon.height().await + APPROACH_BATCH < gap_ends {
        let entry = rig.stake_in_flight();
        if entry
            .as_ref()
            .is_none_or(|entry| entry["state"] != "pending")
        {
            rig.fail(&format!(
                "B began inside its gap, at height {} of {gap_ends}",
                rig.daemon.height().await
            ));
        }
        if !probed {
            rig.does_not_answer("B, inside its gap,", &b_before_bond.target, &expected)
                .await;
            probed = true;
        }
        rig.round(APPROACH_BATCH).await;
    }

    // B comes up, posts, and serves; A stays down.
    let b = from_funding_to_bond(rig, b, Some(gap_ends)).await;
    rig.serves("B", &b.target, &expected).await;
    rig.does_not_answer("A, after B came up,", &a.target, &expected)
        .await;
    Served {
        a,
        b,
        expected,
        stopped_log_from: log_from,
    }
}

/// The alpha.13 gate: the wallet serves (`SINGLE_STAKE_ENTRY.md` §5; Rick,
/// 2026-12-12). One run through the wallet server on the production
/// schedule, complete-tree personas, nothing made by hand:
///
/// 1. shard 0 is closed with ordinary sends and listed final;
/// 2. `stake` A; its funding is mined and found, its due arrives, its onion
///    comes up, its post goes out and the scan matches it;
/// 3. a read from outside, through a Tor the wallet does not own, returns
///    shard 0 from the onion A's bond record names, checked against the
///    chain's rows and the record's receipt key;
/// 4. the claim leg evaluates A and finds nothing;
/// 5. `stake` B while A serves: B's due passes and `staking_info` gives the
///    wait's reason; A still serves and B's onion does not answer;
/// 6. `unstake` A: its onion is down at the reply and does not answer;
/// 7. B's gap is read from the server's log, B's post does not go out
///    below the stop's height plus the gap, and then B's onion comes up and
///    serves shard 0 while A's stays down.
///
/// At most one onion is a property of the host token's type and has its
/// unit tests; this walk reads each onion from outside at each step.
///
/// Red edit: let a second persona begin while another serves (in
/// `stake_engine/persona.rs`, make `BeginServing`'s `AnotherPersonaServing`
/// arm set the slot active as the arm below it does). B's due stake then
/// never waits on A, and the walk fails where it reads the reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "acceptance lane (run_live_daemon_gates.sh GATE_LANE=acceptance), hours: the wallet server on the pinned Tor serves a persona's onion on the public Tor network, read from outside; needs SHEKYLD_BIN, SHEKYL_WALLET_RPC_BIN and SHEKYL_TEST_TOR_BINARY"]
async fn a_stake_serves_and_a_second_waits_its_turn() {
    let rig = Rig::start(0x5a).await;
    let served = serving_walk(&rig).await;
    eprintln!(
        "the serving walk is complete at height {}: A (slot {}) stopped, B (slot {}) serving \
         through {}",
        rig.daemon.height().await,
        served.a.slot,
        served.b.slot,
        rig.outside.socks
    );
}

/// The walk's tail: after the serving walk, the stopped persona's exit and
/// its funds' return, each the wallet's own, with B serving throughout.
///
/// 1. the wallet sends A's exit once consensus admits it, and the wallet's
///    scan no longer holds A's bond;
/// 2. the wallet sweeps A's pool back to the principal;
/// 3. `collect_unstaked` reads the pool empty and no exit or sweep is in
///    flight;
/// 4. B is still bonded and still serves a read from outside, and A's
///    onion does not answer.
///
/// Consensus admits an exit once the cooldown has run from the persona's
/// last served epoch and the slashes through that epoch are settled
/// (CEN-J16). The chain is mined until the exit goes out, at most the
/// cooldown's epochs and the slash grace past the stop. A persona no block
/// producer read has no served epoch, and its cooldown is then already
/// run: on this rig no producer reads over Tor, so the exit follows the
/// stop within blocks, and the bound is the most a served persona waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "acceptance lane (run_live_daemon_gates.sh GATE_LANE=acceptance), long: the serving walk, then the stopped persona's exit and funds' return on the production schedule; needs SHEKYLD_BIN, SHEKYL_WALLET_RPC_BIN and SHEKYL_TEST_TOR_BINARY"]
async fn a_stopped_stake_exits_and_its_funds_come_back() {
    let rig = Rig::start(0x5b).await;
    let served = serving_walk(&rig).await;
    let log_from = served.stopped_log_from;

    let params = shekyl_archival_retention::archival_params();
    let limit = params
        .settlement_epoch_blocks
        .checked_mul(
            params.release_cooldown_epochs
                + shekyl_archival_retention::constants::SLASH_GRACE_EPOCHS
                + 1,
        )
        .expect("the cooldown's blocks fit");
    let said = |line: &str| {
        rig.server
            .log_text()
            .get(log_from..)
            .is_some_and(|said| said.contains(line))
    };
    let mut mined = 0u64;
    while !(said(EXIT_SENT_LINE) && rig.bonds_confirmed() == 1) {
        if mined >= limit {
            rig.fail(&format!(
                "A's exit did not go out and confirm in {mined} blocks of the tail"
            ));
        }
        rig.round(MINE_BATCH).await;
        mined += MINE_BATCH;
    }
    eprintln!("A's exit is on the chain, {mined} blocks into the tail");
    let mut mined = 0u64;
    while !said(FUNDS_BACK_LINE) {
        if mined >= scan_lag() + BLOCK_MARGIN {
            rig.fail("A's funds were not sent back after its exit");
        }
        rig.round(MINE_BATCH).await;
        mined += MINE_BATCH;
    }
    let mut passes = 0usize;
    loop {
        mine_until_pool_drains(&rig.daemon, "A's funds on their way back", 1).await;
        rig.round(MINE_BATCH).await;
        let collected = rig.server.ok("collect_unstaked", json!({}));
        if collected["status"] == "NOTHING_LEFT" {
            break;
        }
        assert_eq!(collected["status"], "SWEPT", "{collected}");
        passes += 1;
        if passes >= COLLECT_PASSES {
            rig.fail("A's pool is not empty after its sweeps");
        }
    }
    let mut mined = 0u64;
    loop {
        let info = rig.staking_info();
        let settled = info["in_flight"]
            .as_array()
            .expect("in_flight is a list")
            .iter()
            .all(|entry| entry["kind"] != "exit" && entry["kind"] != "drain");
        if settled {
            break;
        }
        if mined >= scan_lag() + BLOCK_MARGIN {
            rig.fail("A's exit or its sweep is still in flight");
        }
        rig.round(MINE_BATCH).await;
        mined += MINE_BATCH;
    }
    assert!(
        rig.bonds_confirmed() == 1,
        "B is still bonded: {}",
        rig.staking_info()
    );
    rig.serves(
        "B, after A's funds came back,",
        &served.b.target,
        &served.expected,
    )
    .await;
    rig.does_not_answer("A, exited,", &served.a.target, &served.expected)
        .await;
}
