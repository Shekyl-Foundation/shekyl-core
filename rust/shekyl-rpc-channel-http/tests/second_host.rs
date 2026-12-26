// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The serving loop with a host that is not the daemon: a vocabulary of
//! its own, no console key, and a service that is no router. The daemon's
//! suite holds the loop to the daemon's behaviour; this one holds that
//! nothing in the loop is the daemon's.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use shekyl_rpc_channel::deadline::MESSAGE1_DEADLINE;
use shekyl_rpc_channel::handshake::{
    Client, StaticKeypair, MESSAGE2_LEN, MESSAGE4_LEN, PAYLOAD_LEN,
};
use shekyl_rpc_channel::NetworkId;
use shekyl_rpc_channel_http::call::CallWatch;
use shekyl_rpc_channel_server::listener::{serve, Accept, Leg};
use shekyl_rpc_channel_server::store::{Enroller, Enrollment, Store};
use shekyl_rpc_channel_server::{
    write_payload, Admitted, Grants, Host, NoConsole, Opened, Program, Server, Vocabulary,
};
use shekyl_rpc_stream::RecordStream;
use shekyl_rpc_types::method::OnHangUp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NETWORK: NetworkId = [7; shekyl_rpc_channel::NETWORK_ID_LEN];

/// A vocabulary of one grant, for a program with no console key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct One(u16);

impl Grants for One {
    const ALL: Self = Self(1);
    const VOCABULARY: Vocabulary = Vocabulary::Test;
    type Console = NoConsole;

    fn bits(self) -> u16 {
        self.0
    }

    fn from_bits(bits: u16) -> Option<Self> {
        (bits <= 1).then_some(Self(bits))
    }

    fn to_payload(self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0u8; PAYLOAD_LEN];
        out[1..3].copy_from_slice(&self.0.to_le_bytes());
        out
    }

    fn from_payload(payload: &[u8; PAYLOAD_LEN]) -> Option<Self> {
        Self::from_bits(u16::from_le_bytes([payload[1], payload[2]]))
    }

    fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    fn within(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    fn names(self) -> Vec<&'static str> {
        if self.0 == 1 {
            vec!["one"]
        } else {
            Vec::new()
        }
    }
}

/// A host whose service answers each request with the count of requests
/// its session has answered. Each call ends with its caller.
struct Counting {
    server: Server<One>,
    answered: AtomicUsize,
}

impl Host for Counting {
    type Grants = One;
    type Place = ();

    const NAME: &'static str = "the counter";

    fn server(&self) -> &Server<One> {
        &self.server
    }

    fn place(&self, _client: &[u8; 32], _admitted: Admitted<One>) {}

    async fn serve<S>(&self, session: Opened<One, (), S>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Opened {
            stream,
            closing,
            stop,
            ..
        } = session;
        let call_watch = CallWatch::default();
        let seen = AtomicUsize::new(0);
        let service = service_fn(|_request: Request<Incoming>| {
            let call = call_watch.begin(OnHangUp::Ends, Duration::from_secs(1));
            let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
            self.answered.fetch_add(1, Ordering::SeqCst);
            async move {
                let answer = Response::new(n.to_string());
                drop(call);
                Ok::<_, Infallible>(answer)
            }
        });
        shekyl_rpc_channel_http::serve(stream, service, call_watch.clone(), closing, stop).await;
    }

    async fn refuse_at_cap<S>(&self, stream: RecordStream<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let service = service_fn(|_request: Request<Incoming>| async {
            Ok::<_, Infallible>(Response::new("cap".to_owned()))
        });
        shekyl_rpc_channel_http::answer_once(stream, service).await;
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
    host: Arc<Counting>,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    serving: tokio::task::JoinHandle<()>,
}

async fn served() -> Served {
    let dir = tempfile::tempdir().expect("a directory");
    let store = Store::open(dir.path(), Program::new("counter")).expect("the store opens");
    let key = StaticKeypair::generate().expect("a key");
    let host = Arc::new(Counting {
        server: Server::new(key, NETWORK, store),
        answered: AtomicUsize::new(0),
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
    fn enroll(&self, client: &StaticKeypair) -> [u8; 32] {
        let server = &self.host.server;
        let fingerprint = *client.public().fingerprint().as_bytes();
        server.sessions.change(|held| {
            server
                .store
                .put(
                    held,
                    &fingerprint,
                    Enrollment {
                        ceiling: One::ALL,
                        enrolled_at: 0,
                        by: Enroller::Host,
                    },
                )
                .expect("enrolled");
        });
        fingerprint
    }
}

async fn open(served: &Served, client: &StaticKeypair) -> RecordStream<TcpStream> {
    let mut tcp = TcpStream::connect(served.addr).await.expect("connect");
    let (awaiting, message1) =
        Client::start(&NETWORK, client, served.host.server.public()).expect("message 1");
    tcp.write_all(&message1).await.expect("message 1 sent");
    let mut message2 = vec![0u8; MESSAGE2_LEN];
    tcp.read_exact(&mut message2).await.expect("message 2");
    let ready = awaiting.read_message2(&message2).expect("message 2 opens");
    let (awaiting, message3) = ready
        .write_message3(&write_payload(One::ALL))
        .expect("message 3");
    tcp.write_all(&message3).await.expect("message 3 sent");
    let mut message4 = vec![0u8; MESSAGE4_LEN];
    tcp.read_exact(&mut message4).await.expect("message 4");
    let (established, _ceiling) = awaiting.read_message4(&message4).expect("message 4 opens");
    let (send, recv) = established.into_directions();
    RecordStream::new(tcp, send, recv, MESSAGE1_DEADLINE)
}

/// `requests` written in one flush; the bodies of the answers, in order.
/// `None` in a place is the stream's end before that answer.
async fn ask(stream: &mut RecordStream<TcpStream>, requests: usize) -> Vec<Option<String>> {
    let one = "POST /json_rpc HTTP/1.1\r\nhost: x\r\ncontent-length: 2\r\n\r\n{}";
    let wrote = async {
        stream.write_all(one.repeat(requests).as_bytes()).await?;
        stream.flush().await
    };
    if wrote.await.is_err() {
        return vec![None; requests];
    }
    let mut answers = Vec::new();
    let mut buffered = Vec::new();
    for _ in 0..requests {
        answers.push(read_answer(stream, &mut buffered).await);
    }
    answers
}

/// One HTTP answer's body, by its `content-length`.
async fn read_answer(
    stream: &mut RecordStream<TcpStream>,
    buffered: &mut Vec<u8>,
) -> Option<String> {
    loop {
        if let Some(head_end) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffered[..head_end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse().ok())?;
            let body_start = head_end + 4;
            if buffered.len() >= body_start + length {
                let body = String::from_utf8_lossy(&buffered[body_start..body_start + length])
                    .into_owned();
                buffered.drain(..body_start + length);
                return Some(body);
            }
        }
        let mut chunk = [0u8; 1024];
        match stream.read(&mut chunk).await {
            Ok(n) if n > 0 => buffered.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

/// **Requests that arrive together are served one at a time, in order, by
/// a service that is no router.** Three requests share one write; each is
/// answered with its own count, and the stop waits for the session. Red
/// edit: return before the `serve_connection` in `serve`, and nothing is
/// answered.
#[tokio::test]
async fn a_second_hosts_requests_are_answered_in_order() {
    let served = served().await;
    let client = StaticKeypair::generate().expect("a key");
    let fingerprint = served.enroll(&client);
    let mut stream = open(&served, &client).await;

    assert_eq!(
        ask(&mut stream, 3).await,
        vec![
            Some("1".to_owned()),
            Some("2".to_owned()),
            Some("3".to_owned())
        ]
    );
    assert_eq!(served.host.server.sessions.open(&fingerprint), 1);

    served.stop.send_replace(true);
    served.serving.await.expect("the listener ends");
    assert_eq!(served.host.server.sessions.open(&fingerprint), 0);
    assert_eq!(served.host.answered.load(Ordering::SeqCst), 3);
}

/// **A removed key's next request is not answered**, with any host: the
/// loop reads the removal before it reads the stream. Red edit: drop the
/// `closing.closed()` arm from `serve`, and the request is answered.
#[tokio::test]
async fn a_removed_keys_next_request_is_not_answered() {
    let served = served().await;
    let client = StaticKeypair::generate().expect("a key");
    let fingerprint = served.enroll(&client);
    let mut stream = open(&served, &client).await;
    assert_eq!(ask(&mut stream, 1).await, vec![Some("1".to_owned())]);

    let server = &served.host.server;
    let removed = server.sessions.change(|changing| {
        server
            .store
            .remove(changing, &fingerprint)
            .expect("removed")
    });
    assert_eq!(removed.sessions, 1);
    assert_eq!(ask(&mut stream, 1).await, vec![None]);
    assert_eq!(served.host.answered.load(Ordering::SeqCst), 1);
}
