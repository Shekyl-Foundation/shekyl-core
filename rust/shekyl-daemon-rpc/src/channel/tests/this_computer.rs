// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! "This computer" for a wallet opened before its service was there (Rick,
//! 2026-12-14): the owner's socket until a call finds the service's record,
//! then the service's channel for the transport's life
//! ([`shekyl_rpc_transport::OwnerUntilService`]). Each test drives a real
//! channel listener, an enrolled key, and the record a service publishes.

use std::path::PathBuf;

use shekyl_network::Network;
use shekyl_rpc_client::{Rpc, RpcError, WalletChannelFault};
use shekyl_rpc_rendezvous::{
    service_record_path, Instance, PresenceAt, ServiceChannel, ServiceRecord, StandIn,
};
use shekyl_rpc_transport::local::LocalTarget;
use shekyl_rpc_transport::DaemonTransport;

use super::{client, code, CeilingWord, Duration, Served, Value};

const NETWORK: Network = Network::Regtest;

/// One wallet's account on this computer: its own rendezvous directory,
/// where no node of its own runs, the directory the service publishes its
/// record in, and the wallet's channel key.
struct Account {
    home: tempfile::TempDir,
    services: tempfile::TempDir,
    key_file: PathBuf,
}

impl Account {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("the account's directory");
        let key_file = home.path().join("client.key");
        Self {
            home,
            services: tempfile::tempdir().expect("the service's directory"),
            key_file,
        }
    }

    fn local(&self) -> LocalTarget {
        LocalTarget::test_override(
            NETWORK,
            &Instance::Default,
            Some(self.home.path()),
            Some(self.services.path()),
        )
    }

    fn record(&self) -> PathBuf {
        service_record_path(
            self.services.path(),
            &NETWORK.network_id(),
            &Instance::Default,
        )
    }

    /// The wallet's key, made as a first use makes it, and enrolled on
    /// `served` as the operator's `rpc client add` does.
    fn enroll_on(&self, served: &Served) {
        let first = client::account_target(
            NETWORK,
            client::Leg::ip(served.addr, None),
            served.bundle(),
            Some(&self.key_file),
        );
        assert!(first.is_err(), "a first use makes the key and stops");
        let key = client::read_client_key(&self.key_file)
            .expect("the key reads")
            .expect("the key was made");
        served.enroll(&key, &[CeilingWord::Wallet]);
    }

    /// The service's presence, read before its record (RT-W14 §3.1).
    fn presence(&self) -> PresenceAt {
        PresenceAt::stand_in(
            self.services.path(),
            &NETWORK.network_id(),
            &Instance::Default,
        )
    }

    /// The service there, serving, with the record `served` publishes: its
    /// address, and the bundle of `bundle_of`, which a swapped record makes
    /// another node's. A service says it serves only once its record is
    /// published.
    fn publish(&self, served: &Served, bundle_of: &Served) {
        let record = ServiceRecord {
            channel: Some(ServiceChannel {
                address: served.addr,
                bundle: bundle_of.channel.bundle_show().bundle.0,
            }),
            view: None,
        };
        std::fs::write(self.record(), record.bytes()).expect("the record is published");
        self.presence().stand(Some(StandIn::Serving));
    }

    /// A clean stop: the service withdraws its record, then its presence.
    fn withdraw(&self) {
        std::fs::remove_file(self.record()).expect("a clean stop withdraws the record");
        self.presence().stand(None);
    }

    /// The transport a wallet session opens for "this computer" when no
    /// service is there, as `DaemonTarget::connect` opens it.
    fn transport(&self) -> DaemonTransport {
        shekyl_rpc_transport::OwnerUntilService::for_test(
            self.local(),
            NETWORK,
            Some(self.key_file.clone()),
            &tokio::runtime::Handle::current(),
            Duration::from_secs(5),
        )
    }

    /// This account's own rendezvous: the socket's path, which the Unix
    /// peer-check test fills with something else.
    #[cfg(unix)]
    fn owner_rendezvous(&self) -> PathBuf {
        self.local()
            .path()
            .map(std::path::Path::to_path_buf)
            .expect("a test account names its rendezvous")
    }
}

fn version() -> Vec<u8> {
    br#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#.to_vec()
}

fn on_the_channel(transport: &DaemonTransport) -> bool {
    let DaemonTransport::OwnerUntilService(door) = transport else {
        panic!("this computer opened before its service is the owner-until-service door");
    };
    door.on_the_channel()
}

/// A reply the node gave over the admitted channel. The served node has no
/// node handles, so `version` reaches its handler and answers with that
/// handler's typed refusal, as in `wallet_client`: only an admitted call
/// gets it.
fn answered(reply: &[u8]) {
    let reply: Value = serde_json::from_slice(reply).expect("a JSON reply");
    assert_eq!(code(&reply), Some("daemon.unready"), "{reply}");
}

/// **(a) The wallet first, the service later.** A wallet opened with no
/// node and no record fails its call on the owner's leg. Once the service
/// publishes its record, the next call reaches the node over the channel,
/// with no reopen, and a clone taken before the switch is on the channel
/// too. Red edit: in `LocalRpc::post_until_service`, answer a record that
/// names a channel as the service's refusal (the latched
/// `UntilService::Owner` arm), as the wallet did before; the call after the
/// record is `RpcError::Service` and this fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_opened_before_its_service_reaches_it_when_the_record_appears() {
    let served = Served::start(false).await;
    let account = Account::new();
    account.enroll_on(&served);
    let transport = account.transport();
    let reader = transport.bounded(Duration::from_secs(7));

    let before = transport.post(version()).await.unwrap_err();
    assert!(
        matches!(before, RpcError::ConnectionError(_)),
        "no node and no record is the owner's not-running: {before:?}"
    );
    assert!(!on_the_channel(&transport));

    account.publish(&served, &served);
    let reply = transport
        .post(version())
        .await
        .expect("the call after the record reaches the node over its channel");
    answered(&reply);
    assert!(on_the_channel(&transport));
    let read = reader
        .post(version())
        .await
        .expect("a clone taken before the switch is on the channel too");
    answered(&read);
}

/// **A reply cut short of its `Content-Length` is refused on the door's
/// channel**, once the door is this computer's service, read whole or
/// under a bound, and not as a reply past its bound. The owner's leg of
/// the same door is `shekyl-rpc-transport`'s
/// `a_reply_cut_short_is_refused_on_the_owner_s_leg`. Red edit: in
/// `Session::exchange`, read a body that fails to collect as empty
/// (`unwrap_or_default`) in both arms, and the cut reply is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_cut_short_is_refused_on_the_door_s_channel() {
    use shekyl_rpc_client::ReplyBound;
    let served = Served::start_with(
        false,
        shekyl_rpc_channel::deadline::HANDSHAKE_DEADLINE,
        super::stating(100),
    )
    .await;
    let account = Account::new();
    account.enroll_on(&served);
    account.publish(&served, &served);
    let transport = account.transport();

    let whole = transport.post(super::cut_call()).await;
    assert!(whole.is_err(), "{whole:?}");
    assert!(
        on_the_channel(&transport),
        "the door is the service's channel"
    );
    let bounded = transport
        .post_bounded(super::cut_call(), ReplyBound::bytes(1024))
        .await;
    assert!(
        matches!(&bounded, Err(e) if !matches!(e, RpcError::ReplyPastBound(_))),
        "{bounded:?}"
    );
}

/// **(b) A failed peer check is never the service.** Something not this
/// account's node is at the owner's rendezvous, and a service's record is
/// there and names a node that would admit the wallet, its service not
/// present: the owner's leg is the door. The call is the failed peer
/// check, and stays it after the rendezvous is gone and the service is
/// there: the transport never reads the record. Red edit: in
/// `LocalRpc::post_until_service`, spend the ticket of a failed peer check
/// instead of latching it; the next call finds the service, switches, and
/// this fails.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_peer_check_with_a_record_present_never_switches() {
    let served = Served::start(false).await;
    let account = Account::new();
    account.enroll_on(&served);
    account.publish(&served, &served);
    // A record left with no service present: the owner's leg is tried.
    account.presence().stand(None);
    let rendezvous = account.owner_rendezvous();
    std::fs::write(&rendezvous, b"not a socket").expect("the wrong thing at the rendezvous");
    let transport = account.transport();

    let refused = transport.post(version()).await.unwrap_err();
    assert!(matches!(refused, RpcError::PeerCheck(_)), "{refused:?}");
    assert!(!on_the_channel(&transport));

    std::fs::remove_file(&rendezvous).expect("the rendezvous is gone");
    account.presence().stand(Some(StandIn::Serving));
    let again = transport.post(version()).await.unwrap_err();
    assert!(
        matches!(again, RpcError::PeerCheck(_)),
        "a failed peer check stays the refusal; the record is never read: {again:?}"
    );
    assert!(!on_the_channel(&transport));
}

/// **(b) A record naming another node is refused for good.** The record
/// names the node's address with another node's bundle: the switch is
/// made, and the node cannot read a handshake sealed to another node's key,
/// so the channel is refused as `NotRecognised`, which stops it. The record
/// put right does not undo it: once on the channel, the transport never
/// reads the record again, and the channel's own refusal stands. Red edit: in `OwnerUntilService::post`, clear the
/// door's channel when its post fails, so the next call reads the record
/// again; the corrected record is then admitted and this fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_naming_another_node_is_refused_and_stays_refused() {
    let served = Served::start(false).await;
    let other = Served::start(false).await;
    let account = Account::new();
    account.enroll_on(&served);
    account.publish(&served, &other);
    let transport = account.transport();

    let refused = transport.post(version()).await.unwrap_err();
    assert!(
        matches!(
            refused,
            RpcError::Channel(WalletChannelFault::NotRecognised, _)
        ),
        "{refused:?}"
    );
    assert!(on_the_channel(&transport));

    account.publish(&served, &served);
    let again = transport.post(version()).await.unwrap_err();
    assert!(
        matches!(
            again,
            RpcError::Channel(WalletChannelFault::NotRecognised, _)
        ),
        "the channel's refusal stands; the record is not read again: {again:?}"
    );
    assert!(on_the_channel(&transport));
}

/// **(c) A node restarted under a running wallet.** The wallet switched to
/// the service's channel. The node stops and withdraws its record; calls
/// in the gap are the channel's own faults, never the owner's leg chosen
/// again. The node starts again with its key and enrollments, publishes
/// its record, and the next call reaches it on the same channel, with no
/// reopen. Red edit: in `OwnerUntilService::post`, clear the door's channel
/// when its post fails; the second call in the gap goes to the owner's leg
/// (`RpcError::ConnectionError`) and this fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_restarted_under_a_running_wallet_is_reached_again_on_its_channel() {
    let served = Served::start(false).await;
    let account = Account::new();
    account.enroll_on(&served);
    let transport = account.transport();
    account.publish(&served, &served);
    answered(
        &transport
            .post(version())
            .await
            .expect("the switch to the channel"),
    );

    let halted = served.halt().await;
    account.withdraw();
    for call in ["first", "second"] {
        let gap = transport.post(version()).await.unwrap_err();
        assert!(
            matches!(gap, RpcError::Channel(..)),
            "the {call} call in the gap is the channel's fault, not the owner's: {gap:?}"
        );
        assert!(on_the_channel(&transport));
    }

    let served = Served::resume(halted).await;
    account.publish(&served, &served);
    let reply = transport
        .post(version())
        .await
        .expect("the restarted node is reached on the same channel");
    answered(&reply);
    assert!(on_the_channel(&transport));
}
