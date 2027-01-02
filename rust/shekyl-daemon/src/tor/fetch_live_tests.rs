// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! `SF-D14`'s live test (Rick, 2027-01-01): a challenge read through this
//! daemon's managed Tor recovers when the holder's Tor is replaced, by
//! fetching the holder's descriptor before its redial
//! (`ARCHIVAL_SHARD_FETCH.md`, `SF-D14`, "The live test").
//!
//! The requester is the daemon's own supervisor loop over a real Tor, and
//! the descriptor fetch is [`super::Prepared::descriptor_fetch`], the one
//! `run.rs` gives the node. The holder is a serving endpoint published on a
//! Tor of the test's own.

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shekyl_archival_fetch_sched::{
    challenge_read, BlockSpan, ChallengeDraw, ClosedShard, DescriptorFetch, DescriptorFetched,
    DiscardTxs, FactsFault, FetchScheduler, FetchTarget, Holder, HolderSource, NeedBudget,
    PFetchClient, ServingEndpoint, ShardClose, ShardFacts, ShardFinality, ShardStanding, Timeouts,
};
use shekyl_archival_retention::PassStream;
use shekyl_p_loopback::{fixture_body, fixture_expectation, one_shard, FIXTURE_SHARD_ID};
use shekyl_p_serve::test_support::{self, TestEndpoint};
use shekyl_p_serve::{PassSigner, TestReceiptKeySigner};
use shekyl_tor_control_client::binary::VerifiedTorBinary;
use shekyl_tor_control_client::control::{
    parse_event, BootstrapState, Command, EventReceiver, EventSink, HsDescAction, OnionPow,
    PortLinePath, ServingListener, SocksTimeout, TorEvent,
};
use shekyl_tor_control_client::onion_identity::OnionIdentity;
use shekyl_tor_supervisor::{DaemonTorConfig, DaemonTorControl, DataDirs, InstanceRoot};
use shekyl_types::{BlockHash, BlockHeight, PCanonicalId, ShardId};

use super::loop_tests::{network, on_the_loops_runtime, HELD_NETWORKS};
use super::*;

/// The requester's chain tip, and the height the holder's receipt key
/// signs at: the anchor a challenge read names is below it.
const OWN_HEIGHT: u64 = 10_000;
/// Where the served shard closed.
const CLOSE_HEIGHT: u64 = 9_000;
const SHARD: ShardId = ShardId::from_raw(FIXTURE_SHARD_ID);
/// The onion's virtual port: the one the fetch client dials.
const VIRTUAL_PORT: u16 = shekyl_curve_tree::serving_route::SERVING_VIRTUAL_PORT;
/// A test's hang bound on a Tor reaching its network, or an onion's upload:
/// not a daemon deadline.
const TOR_WAIT: Duration = Duration::from_secs(600);
/// How many times the warm read is tried before the test gives up on the
/// holder's first publish.
const WARM_READS: u32 = 10;

/// The closed shard the holder serves, as the requester's chain would
/// place it.
struct Facts;

impl ShardFacts for Facts {
    fn tip_height(&self) -> Result<BlockHeight, FactsFault> {
        Ok(BlockHeight::from_raw(OWN_HEIGHT))
    }

    fn block_hash_at(&self, height: BlockHeight) -> Result<Option<BlockHash>, FactsFault> {
        if height.to_raw() > OWN_HEIGHT {
            return Ok(None);
        }
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&height.to_raw().to_le_bytes());
        Ok(Some(BlockHash::from_bytes(bytes)))
    }

    fn shard(&self, shard_id: ShardId) -> Result<ShardStanding, FactsFault> {
        assert_eq!(shard_id, SHARD, "the test reads one shard");
        Ok(ShardStanding::Closed(Box::new(ClosedShard {
            expected: fixture_expectation(shard_id.to_raw()),
            span: BlockSpan {
                first: BlockHeight::from_raw(8_990),
                last: BlockHeight::from_raw(CLOSE_HEIGHT),
                first_timestamp: 1_700_000_000,
                last_timestamp: 1_700_001_200,
                coinbase_outputs: 11,
                tx_outputs: 2,
            },
            close: ShardClose {
                height: BlockHeight::from_raw(CLOSE_HEIGHT),
                hash: BlockHash::from_bytes([0xc1; 32]),
            },
            finality: ShardFinality {
                final_height: BlockHeight::from_raw(CLOSE_HEIGHT),
                tip: BlockHeight::from_raw(OWN_HEIGHT),
            },
        })))
    }
}

/// The one holder: a challenge read dials only the drawn persona.
struct Holders(Holder);

impl HolderSource for Holders {
    fn holders_of(&self, _shard_id: ShardId) -> Result<Vec<Holder>, FactsFault> {
        Ok(vec![self.0.clone()])
    }

    fn support_holders_of(&self, _shard_id: ShardId) -> Result<Vec<Holder>, FactsFault> {
        Ok(Vec::new())
    }
}

/// The Tor `SHEKYL_TEST_TOR_BINARY` names. Its pin is not this test's
/// subject.
fn tor_binary() -> VerifiedTorBinary {
    let path = std::env::var_os("SHEKYL_TEST_TOR_BINARY")
        .expect("SHEKYL_TEST_TOR_BINARY names a tor binary");
    VerifiedTorBinary::unchecked_for_test(path.into())
}

/// A holder's Tor: launched in its own root under `dir`, on its network,
/// subscribed to `HS_DESC`, with its process id.
struct HolderTor {
    control: DaemonTorControl,
    events: EventReceiver,
    pid: i32,
}

impl HolderTor {
    async fn launch(dir: &Path, tor: &VerifiedTorBinary) -> Self {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .expect("the holder's root, owner-only");
        let root = Arc::new(
            InstanceRoot::at(dir)
                .claim_for_tests()
                .expect("the holder's root is claimed"),
        );
        let (events, receiver) = EventSink::bounded();
        let mut control = DaemonTorControl::launch(DaemonTorConfig {
            tor_binary: tor.clone().into(),
            dirs: DataDirs::PerBoot,
            root,
            events,
            reply_deadline: Duration::from_secs(30),
            socks_timeout: SocksTimeout::TorDefault,
            guard_state: None,
            listener: ServingListener::none(),
        })
        .await
        .expect("the holder's Tor launches");
        reach_the_network(&mut control).await;
        control
            .ask(Command::SetEvents(vec!["HS_DESC".to_owned()]))
            .await
            .expect("SETEVENTS HS_DESC");
        let reply = control
            .ask(Command::GetInfo(vec!["process/pid".to_owned()]))
            .await
            .expect("GETINFO process/pid");
        let pid = reply
            .lines()
            .first()
            .and_then(|line| line.strip_prefix("process/pid="))
            .and_then(|pid| pid.parse().ok())
            .expect("the holder's Tor's pid");
        Self {
            control,
            events: receiver,
            pid,
        }
    }

    /// Publish `identity` to the endpoint's socket, and wait until a
    /// directory holds the descriptor.
    async fn publish(&mut self, identity: &OnionIdentity, endpoint: &TestEndpoint) {
        let id = self
            .control
            .asker()
            .add_onion_unix(
                identity,
                VIRTUAL_PORT,
                PortLinePath::new(endpoint.target().path()).expect("the socket's path"),
                8,
                OnionPow::default(),
            )
            .await
            .expect("the holder's onion is added");
        let hang = tokio::time::Instant::now() + TOR_WAIT;
        loop {
            let reply = tokio::time::timeout_at(hang, self.events.recv())
                .await
                .expect("the holder's descriptor was uploaded within the wait")
                .expect("the holder's Tor's events stay open");
            if let Some(TorEvent::HsDesc(desc)) = parse_event(&reply) {
                if desc.action == HsDescAction::Uploaded && desc.address.as_ref() == Some(&id) {
                    return;
                }
            }
        }
    }
}

/// Wait until `control`'s Tor reaches its network (the supervisor crate's
/// own live tests' recipe).
async fn reach_the_network(control: &mut DaemonTorControl) {
    let hang = tokio::time::Instant::now() + TOR_WAIT;
    let mut watch = control.watch_bootstrap();
    loop {
        match *watch.borrow() {
            BootstrapState::Ready => {
                control.mark_bootstrapped();
                return;
            }
            BootstrapState::Failed => panic!("the holder's Tor died before its network"),
            BootstrapState::Connecting { .. } => {}
        }
        tokio::time::timeout_at(hang, watch.changed())
            .await
            .expect("the holder's Tor reached its network within the wait")
            .expect("the bootstrap watch stays open");
    }
}

/// A holder's Tor held frozen, killed when this drops: at the test's end,
/// and when it fails. Declared after the Tor's control, so it drops first.
struct Frozen(i32);

impl Frozen {
    fn freeze(pid: i32) -> Self {
        let frozen = Self(pid);
        rustix::process::kill_process(frozen.pid(), rustix::process::Signal::STOP)
            .expect("the holder's Tor is frozen");
        frozen
    }

    fn pid(&self) -> rustix::process::Pid {
        rustix::process::Pid::from_raw(self.0).expect("a process id")
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        let _gone = rustix::process::kill_process(self.pid(), rustix::process::Signal::KILL);
    }
}

/// The attempt line `log` has for attempt `n`, as the scheduler logs it:
/// counted from 1.
fn attempt_line(log: &str, n: usize) -> Option<&str> {
    let field = format!("attempt={n} ");
    log.lines()
        .find(|line| line.contains("shard fetch: an attempt") && line.contains(&field))
}

/// **A challenge read recovers after the holder's Tor is replaced**
/// (`SF-D14`, ruled 2027-01-01).
///
/// A warm read leaves the requester's Tor holding the holder's descriptor.
/// The holder's Tor is then frozen, so its introduction points still
/// acknowledge and never answer, and a new Tor publishes the same onion
/// key with new points. The next read's first dial goes to the old
/// descriptor and times out; the daemon's managed Tor fetches the
/// descriptor; the redial reaches the same holder through its new Tor,
/// within the challenge budget. A first dial that does not fail proves
/// nothing, and fails the test.
///
/// Red edits: drop `with_descriptor_fetch` from the client (no fetch is
/// asked, and the redial dials the old descriptor); pass the holder's
/// hostname to `ServiceId::parse` unstripped in `holder_service_id` (the
/// fetch is not asked).
#[test]
#[ignore = "live: requires a Tor via SHEKYL_TEST_TOR_BINARY and the network; three Tors, a publish and a republish"]
fn a_challenge_read_recovers_after_the_holders_tor_is_replaced() {
    on_the_loops_runtime(|dir| async move {
        let tor = tor_binary();

        // The requester: this daemon's supervisor over a managed Tor, and
        // the descriptor fetch the node is given, each answer kept.
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("the data directory");
        let (prepared, feeds) = prepare(None);
        let production = prepared.descriptor_fetch();
        let fetched = Arc::new(Mutex::new(Vec::new()));
        let fetch: DescriptorFetch = {
            let fetched = Arc::clone(&fetched);
            Arc::new(move |onion: String| {
                let ask = production(onion);
                let fetched = Arc::clone(&fetched);
                Box::pin(async move {
                    let answer = ask.await;
                    fetched.lock().expect("the answers").push(answer);
                    answer
                })
            })
        };
        let Prepared {
            node_owner,
            node_inbox,
            owner,
            inbox,
            ..
        } = prepared;
        let network = network(dir.path(), feeds);
        HELD_NETWORKS.with(|held| held.borrow_mut().push(network.clone()));
        let forward = ForwardNoted::default();
        let task = tokio::spawn(drive(
            Supervises::Managed {
                pin: shekyl_tor_supervisor::PinSource::unchecked(tor.clone()),
                onion: shekyl_tor_supervisor::OnionSource::PerBoot,
            },
            policy(),
            true,
            18_021,
            root(&data_dir, RunMode::User),
            Inboxes {
                node: node_inbox,
                instance: inbox,
                forward: forward.clone(),
            },
            network.clone(),
        ));
        let supervisor = Supervisor {
            node_owner,
            owner,
            forward,
            task: Some(task),
            managed: true,
        };
        let route = network.clone();
        let client =
            PFetchClient::with_route(Arc::new(move || route.managed_socks()), Timeouts::DEFAULT)
                .with_descriptor_fetch(fetch);

        // The holder: the fixture shard on a serving endpoint, its onion on
        // a Tor of its own.
        let signer = Arc::new(TestReceiptKeySigner::ephemeral(BlockHeight::from_raw(
            OWN_HEIGHT,
        )));
        let endpoint = test_support::bind(
            one_shard(FIXTURE_SHARD_ID, fixture_body()),
            Arc::clone(&signer) as Arc<dyn PassSigner>,
        )
        .await;
        let identity = OnionIdentity::from_keypair(
            shekyl_onion_key::OnionKeypair::ephemeral().expect("the OS random source"),
        );
        let holder = Holder {
            id: PCanonicalId::from_bytes([1; 32]),
            target: FetchTarget {
                endpoint: ServingEndpoint::from_record_bytes(identity.public_key()),
                verifying_key: signer.public_key().clone(),
            },
        };
        let scheduler =
            FetchScheduler::new(Arc::new(Facts), Arc::new(Holders(holder.clone())), client);
        let mut first = HolderTor::launch(&dir.path().join("holder-1"), &tor).await;
        first.publish(&identity, &endpoint).await;

        let hang = tokio::time::Instant::now() + TOR_WAIT;
        while network.managed_socks().is_none() {
            assert!(
                tokio::time::Instant::now() < hang,
                "the managed Tor published no route within the wait"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let draw = |draw| ChallengeDraw {
            stream: PassStream::Economy,
            seed: [0x11; 32],
            block_hash: BlockHash::from_bytes([0x22; 32]),
            draw,
            attempt: 0,
        };

        // 1. The warm read: the requester's Tor now holds the descriptor.
        // A read just after the first upload can ask a directory the
        // descriptor has not reached; the warm read is the setup, so it is
        // read again until served.
        let mut warm_reads = 0;
        let mut warm_misses = Vec::new();
        let warm = loop {
            warm_reads += 1;
            match challenge_read(
                &scheduler,
                &holder,
                SHARD,
                draw(0),
                Arc::new(DiscardTxs),
                NeedBudget::DEFAULT,
            )
            .await
            {
                Ok(read) => break read,
                Err(error) if warm_reads < WARM_READS => {
                    warm_misses.push(error.to_string());
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                Err(error) => panic!(
                    "the warm read was not served in {WARM_READS}: {error}; before it: \
                     {warm_misses:#?}"
                ),
            }
        };
        assert_eq!(warm.holder, holder.id);
        // What the warm reads' redials fetched is the setup's, not the
        // read after's.
        fetched.lock().expect("the answers").clear();

        // 2. The holder's Tor freezes; a new one publishes the same key.
        let frozen = Frozen::freeze(first.pid);
        let mut second = HolderTor::launch(&dir.path().join("holder-2"), &tor).await;
        second.publish(&identity, &endpoint).await;

        // 3. The read after: its first dial meets the old descriptor.
        let budget = NeedBudget::DEFAULT
            .ceiling(&Timeouts::DEFAULT)
            .expect("the challenge budget's ceiling");
        let captured = shekyl_test_log::capture(tracing::Level::INFO);
        let started = tokio::time::Instant::now();
        let after = challenge_read(
            &scheduler,
            &holder,
            SHARD,
            draw(1),
            Arc::new(DiscardTxs),
            NeedBudget::DEFAULT,
        )
        .await;
        let took = started.elapsed();
        let log = captured.text();
        // Every failure below carries the read's time and its log.
        let seen = format!("the read took {took:?}; its log:\n{log}");

        let first_dial = attempt_line(&log, 1)
            .unwrap_or_else(|| panic!("the read logged no first attempt; {seen}"));
        assert!(
            first_dial.contains("an attempt failed") && first_dial.contains("dial timed out"),
            "the first dial after the replacement did not time out, so the test proved \
             nothing; {seen}"
        );
        let answers = fetched.lock().expect("the answers").clone();
        assert!(
            answers.last() == Some(&DescriptorFetched::Received)
                && answers[..answers.len() - 1]
                    .iter()
                    .all(|answer| *answer == DescriptorFetched::Failed),
            "the managed Tor fetched the holder's descriptor before the redial, asking \
             again only after a directory failed: {answers:?}; {seen}"
        );
        let read =
            after.unwrap_or_else(|error| panic!("the redial was not served: {error}; {seen}"));
        assert_eq!(
            read.holder, holder.id,
            "the same holder served the redial; {seen}"
        );
        assert!(
            attempt_line(&log, 2).is_some_and(|line| line.contains("served the shard")),
            "the redial served the shard; {seen}"
        );
        assert!(
            took <= budget,
            "past the challenge budget's {budget:?}; {seen}"
        );

        drop(frozen);
        drop(first);
        let _torn = second.control.shutdown().await;
        supervisor.shutdown().await;
    });
}
