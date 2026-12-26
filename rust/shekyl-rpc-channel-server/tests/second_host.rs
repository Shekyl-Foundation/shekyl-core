// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The channel's server with a host that is not the daemon: a vocabulary of
//! three grants, and a session that carries bytes and no HTTP. The daemon's
//! own suite holds the server to the daemon's behaviour; this one holds
//! that nothing in the server is the daemon's.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shekyl_rpc_channel::deadline::MESSAGE1_DEADLINE;
use shekyl_rpc_channel::handshake::{
    Client, StaticKeypair, MESSAGE2_LEN, MESSAGE4_LEN, PAYLOAD_LEN,
};
use shekyl_rpc_channel::NetworkId;
use shekyl_rpc_channel_server::listener::{serve, Accept, Leg};
use shekyl_rpc_channel_server::store::StoreError;
use shekyl_rpc_channel_server::store::{Enroller, Enrollment, Store};
use shekyl_rpc_channel_server::{
    read_payload, write_payload, Admitted, Grants, Host, NoConsole, Opened, Program, Server,
    Vocabulary,
};
use shekyl_rpc_stream::RecordStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NETWORK: NetworkId = [7; shekyl_rpc_channel::NETWORK_ID_LEN];

/// A vocabulary of three grants, for a program with no console key. It is
/// careless on purpose: it writes no first byte and reads any, so what
/// keeps the daemon's payload from its table is the server's check alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Three(u16);

const HAND: Three = Three(1);
const HALT: Three = Three(2);
const READ: Three = Three(4);

impl Grants for Three {
    const ALL: Self = Self(7);
    const VOCABULARY: Vocabulary = Vocabulary::Test;
    type Console = NoConsole;

    fn bits(self) -> u16 {
        self.0
    }

    fn from_bits(bits: u16) -> Option<Self> {
        (bits <= Self::ALL.0).then_some(Self(bits))
    }

    fn to_payload(self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        out[1..3].copy_from_slice(&self.0.to_le_bytes());
        out
    }

    fn from_payload(payload: &[u8; PAYLOAD_LEN]) -> Option<Self> {
        if payload[3..].iter().any(|&byte| byte != 0) {
            return None;
        }
        Self::from_bits(u16::from_le_bytes([payload[1], payload[2]]))
    }

    fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    fn within(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    fn names(self) -> Vec<&'static str> {
        [(HAND, "hand"), (HALT, "halt"), (READ, "read")]
            .into_iter()
            .filter(|(grant, _)| grant.within(self))
            .map(|(_, name)| name)
            .collect()
    }
}

fn union(a: Three, b: Three) -> Three {
    Three(a.0 | b.0)
}

/// A host that answers each four bytes it reads with the session's grant
/// and its place.
struct Echo {
    server: Server<Three>,
    places: AtomicUsize,
    served: AtomicUsize,
}

impl Host for Echo {
    type Grants = Three;
    type Place = usize;

    const NAME: &'static str = "the echo";

    fn server(&self) -> &Server<Three> {
        &self.server
    }

    fn place(&self, _client: &[u8; 32], _admitted: Admitted<Three>) -> usize {
        self.places.fetch_add(1, Ordering::SeqCst) + 1
    }

    async fn serve<S>(&self, session: Opened<Three, usize, S>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.served.fetch_add(1, Ordering::SeqCst);
        let Opened {
            grant,
            place,
            mut stream,
            mut closing,
            mut stop,
            ..
        } = session;
        let answer = [
            u8::try_from(grant.bits()).expect("three bits"),
            u8::try_from(place).expect("a small place"),
        ];
        loop {
            let mut asked = [0u8; 4];
            tokio::select! {
                biased;
                () = closing.closed() => return,
                () = stop.stopped() => break,
                read = stream.read_exact(&mut asked) => {
                    if read.is_err() || stream.write_all(&answer).await.is_err() {
                        return;
                    }
                    if stream.flush().await.is_err() {
                        return;
                    }
                }
            }
        }
        drop(stream.shutdown().await);
    }

    async fn refuse_at_cap<S>(&self, mut stream: RecordStream<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        drop(stream.write_all(b"cap").await);
        drop(stream.shutdown().await);
    }
}

struct Tcp(TcpListener);

impl Accept for Tcp {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        loop {
            if let Ok(accepted) = self.0.accept().await {
                return accepted;
            }
        }
    }
}

struct Served {
    _dir: tempfile::TempDir,
    host: Arc<Echo>,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    serving: tokio::task::JoinHandle<()>,
}

async fn served() -> Served {
    let dir = tempfile::tempdir().expect("a directory");
    let store = Store::open(dir.path(), Program::new("echo")).expect("the store opens");
    let key = StaticKeypair::generate().expect("a key");
    let host = Arc::new(Echo {
        server: Server::new(key, NETWORK, store),
        places: AtomicUsize::new(0),
        served: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("an address");
    let (stop, mut stopped) = watch::channel(false);
    let serving = tokio::spawn(serve(
        Tcp(listener),
        Leg::Network,
        Arc::clone(&host),
        async move {
            drop(stopped.wait_for(|&s| s).await);
        },
    ));
    Served {
        _dir: dir,
        host,
        addr,
        stop,
        serving,
    }
}

impl Served {
    fn enroll(&self, client: &StaticKeypair, ceiling: Three) {
        let server = &self.host.server;
        let fingerprint = *client.public().fingerprint().as_bytes();
        server.sessions.change(|held| {
            server
                .store
                .put(
                    held,
                    &fingerprint,
                    Enrollment {
                        ceiling,
                        enrolled_at: 0,
                        by: Enroller::Host,
                    },
                )
                .expect("enrolled");
        });
    }
}

/// The client's handshake with `payload` as its request. `None` when the
/// server closed before message 4.
async fn open(
    served: &Served,
    client: &StaticKeypair,
    payload: &[u8; PAYLOAD_LEN],
) -> Option<(RecordStream<TcpStream>, [u8; PAYLOAD_LEN])> {
    let mut tcp = TcpStream::connect(served.addr).await.expect("connect");
    let (awaiting, message1) =
        Client::start(&NETWORK, client, served.host.server.public()).expect("message 1");
    tcp.write_all(&message1).await.expect("message 1 sent");
    let mut message2 = vec![0u8; MESSAGE2_LEN];
    tcp.read_exact(&mut message2).await.expect("message 2");
    let ready = awaiting.read_message2(&message2).expect("message 2 opens");
    let (awaiting, message3) = ready.write_message3(payload).expect("message 3");
    tcp.write_all(&message3).await.expect("message 3 sent");
    let mut message4 = vec![0u8; MESSAGE4_LEN];
    tcp.read_exact(&mut message4).await.ok()?;
    let (established, ceiling) = awaiting.read_message4(&message4).expect("message 4 opens");
    let (send, recv) = established.into_directions();
    Some((
        RecordStream::new(tcp, send, recv, MESSAGE1_DEADLINE),
        ceiling,
    ))
}

/// One question; the session's grant and place, or `None` at the stream's
/// end.
async fn ask(stream: &mut RecordStream<TcpStream>) -> Option<(Three, usize)> {
    stream.write_all(b"what").await.ok()?;
    stream.flush().await.ok()?;
    let mut answer = [0u8; 2];
    stream.read_exact(&mut answer).await.ok()?;
    Some((Three(u16::from(answer[0])), usize::from(answer[1])))
}

/// **A host's own vocabulary travels the handshake and the store.** A
/// client enrolled for two of three grants that asks for all three is told
/// its ceiling in message 4 and served the two; the host is handed what it
/// took under the index's lock. Red edit: hand the host `request` in
/// `listener::connection`, and it is served all three.
#[tokio::test]
async fn a_second_vocabulary_is_admitted_clamped_and_served() {
    let served = served().await;
    let client = StaticKeypair::generate().expect("a key");
    let ceiling = union(HAND, READ);
    served.enroll(&client, ceiling);

    let (mut stream, told) = open(&served, &client, &write_payload(Three::ALL))
        .await
        .expect("a session");
    // The vocabulary wrote no first byte. The server did.
    assert_eq!(told[0], Vocabulary::Test.byte());
    assert_eq!(read_payload::<Three>(&told), Some(ceiling));
    assert_eq!(ask(&mut stream).await, Some((ceiling, 1)));
    let fingerprint = *client.public().fingerprint().as_bytes();
    assert_eq!(served.host.server.sessions.open(&fingerprint), 1);

    let (mut second, _) = open(&served, &client, &write_payload(HAND))
        .await
        .expect("a session");
    assert_eq!(ask(&mut second).await, Some((HAND, 2)));

    // The stop waits for both sessions, which the host shuts down.
    served.stop.send_replace(true);
    served.serving.await.expect("the listener ends");
    assert_eq!(served.host.server.sessions.open(&fingerprint), 0);
    assert_eq!(served.host.served.load(Ordering::SeqCst), 2);
}

/// Lines the listener writes under `global`, on this thread.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl Lines {
    fn contains(&self, part: &str) -> bool {
        self.0
            .lock()
            .expect("the lines")
            .iter()
            .any(|line| line.contains(part))
    }
}

struct Message<'a>(&'a mut String);

impl tracing::field::Visit for Message<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            *self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Lines {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::Id {
        tracing::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::Id, _follows: &tracing::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() == "global" {
            let mut line = String::new();
            event.record(&mut Message(&mut line));
            self.0.lock().expect("the lines").push(line);
        }
    }
    fn enter(&self, _span: &tracing::Id) {}
    fn exit(&self, _span: &tracing::Id) {}
}

/// **A key that is not enrolled gets no message 4**, and one enrolled in
/// the store is not admitted by a payload of another vocabulary: the
/// daemon's request is not read as this host's, and the log names that
/// client. This vocabulary reads any first byte, so the refusal is the
/// server's. Red edit: drop the first byte's check in `read_payload`, and
/// the daemon's grant is served; drop the line in `note_unreadable`, and
/// this test finds none.
#[tokio::test(flavor = "current_thread")]
async fn an_unenrolled_key_and_another_vocabulary_are_not_served() {
    let lines = Lines::default();
    let _captured = tracing::subscriber::set_default(lines.clone());
    let served = served().await;
    let stranger = StaticKeypair::generate().expect("a key");
    assert!(open(&served, &stranger, &write_payload(Three::ALL))
        .await
        .is_none());

    let client = StaticKeypair::generate().expect("a key");
    served.enroll(&client, Three::ALL);
    // One grant of the daemon's, whose bits this vocabulary also defines
    // and whose payload it would read: the first byte is what refuses it.
    let daemons = shekyl_rpc_grants::GrantSet::of(&[shekyl_rpc_grants::Grant::ALL[0]]);
    assert!(Three::from_bits(daemons.bits()).is_some());
    assert!(Three::from_payload(&daemons.to_payload()).is_some());
    assert_eq!(read_payload::<Three>(&daemons.to_payload()), None);
    let (mut stream, _) = open(&served, &client, &daemons.to_payload())
        .await
        .expect("message 4: the request is read after the first record");
    assert_eq!(ask(&mut stream).await, None);
    assert_eq!(served.host.served.load(Ordering::SeqCst), 0);
    assert_eq!(served.host.places.load(Ordering::SeqCst), 0);
    let fingerprint = hex::encode(client.public().fingerprint().as_bytes());
    assert!(
        lines.contains(&format!("client {fingerprint} from 127.0.0.1:"))
            && lines.contains("not a grant the echo reads"),
        "{:?}",
        lines.0.lock().expect("the lines")
    );
}

/// **A removal under the index's lock closes the key's sessions**, with
/// any host. Red edit: drop `closing.closed()` from the host's loop, and
/// the removed key is answered again.
#[tokio::test]
async fn a_removed_key_is_closed() {
    let served = served().await;
    let client = StaticKeypair::generate().expect("a key");
    served.enroll(&client, READ);
    let (mut stream, _) = open(&served, &client, &write_payload(READ))
        .await
        .expect("a session");
    assert_eq!(ask(&mut stream).await, Some((READ, 1)));

    let fingerprint = *client.public().fingerprint().as_bytes();
    let server = &served.host.server;
    let closed = server.sessions.change(|changing| {
        server
            .store
            .remove(changing, &fingerprint)
            .expect("removed")
    });
    assert!(closed.enrollment);
    assert_eq!(closed.sessions, 1);
    assert_eq!(ask(&mut stream).await, None);
    assert!(open(&served, &client, &write_payload(READ)).await.is_none());
}

/// **A program with no console key has no console cell.** Its vocabulary
/// has no value that admits one, writes the cell or names the console's
/// leg, so those do not compile for it. What is left is a file: a store a
/// program with a console key wrote is refused by the read-only check and
/// at the open, and not one byte of it changes. Red edit: drop the cell's
/// read in `judge_file`, and the check passes and the open rewrites the
/// file before it refuses.
#[test]
fn a_store_with_a_console_cell_is_not_this_programs() {
    let dir = tempfile::tempdir().expect("a directory");
    let nodes = Store::<shekyl_rpc_grants::GrantSet>::open(dir.path(), Program::new("node"))
        .expect("the store opens");
    nodes.commit_console(&[9; 32], None).expect("the cell");
    drop(nodes);
    let file = dir
        .path()
        .join(shekyl_rpc_channel_server::store::STORE_FILE);
    let before = std::fs::read(&file).expect("the store's file");

    let checked = Store::<Three>::check(dir.path(), Program::new("echo"));
    assert!(
        matches!(checked, Err(StoreError::ConsoleCell(..))),
        "the read-only check: {checked:?}"
    );
    let Err(refused) = Store::<Three>::open(dir.path(), Program::new("echo")) else {
        panic!("a store with a console key opened for a program that has none");
    };
    assert!(matches!(refused, StoreError::ConsoleCell(..)), "{refused}");
    assert!(
        refused.to_string().contains("the echo has none"),
        "{refused}"
    );
    assert!(
        std::fs::read(&file).expect("the store's file") == before,
        "the refused file was written to"
    );

    let nodes = Store::<shekyl_rpc_grants::GrantSet>::open(dir.path(), Program::new("node"))
        .expect("left as it was");
    assert_eq!(nodes.console().expect("read"), Some([9; 32]));
}
