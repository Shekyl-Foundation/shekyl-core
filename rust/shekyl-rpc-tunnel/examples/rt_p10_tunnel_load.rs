// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! RT-P10: is the tunnel's pool the right size under load?
//! (`docs/design/RPC_CHANNEL.md` §8, §13.)
//!
//! The registration is `docs/benchmarks/rt_p10_tunnel_pool_load_20261211.md`.
//! It fixes, before any registered run, the arms, the rates, what is stamped,
//! the outcome classes and the pass lines. Read it before changing this file.
//!
//! Four commands write tab-separated rows. Four more, on the floor device,
//! prepare the daemon through its owner's leg, in the private socket
//! directory the run names (`rpc-socket-dir`): a session directory is
//! removed when the login that made it ends, and the run starts the daemon
//! from a login that does.
//!
//! - `address`: a throwaway regtest address, from a fixed seed, for the one
//!   armed start's `mine-address`.
//! - `generate`: mine the blocks arm L reads, on a daemon started with
//!   `--dev-rpc` for that one start (the measured starts run without it).
//! - `bundle`: write the node's bundle, as `rpc bundle show` prints it.
//! - `enroll`: enroll a tunnel's key with the `view` ceiling.
//! - `forward`: a counting forwarder between one tunnel and the daemon. Each
//!   connection it accepts is one session the tunnel opened.
//! - `load`: open-loop arrivals at a fixed rate, one request per connection.
//! - `burst`: N connections opened at the same instant, one request each.
//! - `strangers`: N connections to the daemon's channel port that never
//!   finish a handshake, held by redialing, with an enrolled probe each
//!   second.
//!
//! Every time a row carries is in nanoseconds. `forward` and the `# start`
//! line the others write are on the Unix epoch, so one host's files line up;
//! the request rows are from that start.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write as _};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shekyl_daemon_config::Network;
use shekyl_rpc_channel::handshake::MESSAGE1_WIRE_LEN;
use shekyl_rpc_rendezvous::Instance;
use shekyl_rpc_transport::channel::{bundle_text, ChannelFault};
use shekyl_rpc_transport::local::LocalTarget;
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::kinds::{Count, Height, NoParams};
use shekyl_rpc_types::method::RpcMethod;
use shekyl_rpc_types::wire::block::{BlockSelect, BlockShowSelect, GenerateCount};
use shekyl_rpc_types::wire::rpc::{CeilingWord, ClientCeiling};
use shekyl_rpc_types::wire::shared::Selector;
use shekyl_rpc_types::wire::{
    BlockShow, ChainHeight, DevBlockGenerate, RpcBundleShow, RpcClientAdd,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// The registered consumer's timeout, from the call to `connect`.
const CONSUMER_TIMEOUT: Duration = Duration::from_secs(30);

/// The enrolled probe's own bound in the stranger step: it is read once a
/// second, so it gives up before the next one is due.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// How much of a message 1 a partial stranger sends before it goes silent.
const PARTIAL_LEN: usize = 1_000;

/// The seed of the fixed stream arm L's heights and the garbage strangers'
/// bytes are drawn from, so two runs offer the same requests.
const SEED: u64 = 0x5254_5031_3020_4c44;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let options = match Options::parse(rest) {
        Ok(options) => options,
        Err(why) => {
            eprintln!("{why}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let owner_command = match command.as_str() {
        "address" => Some(address()),
        "generate" => Some(generate(&options)),
        "bundle" => Some(bundle(&options)),
        "enroll" => Some(enroll(&options)),
        _ => None,
    };
    if let Some(done) = owner_command {
        return match done {
            Ok(printed) => {
                println!("{printed}");
                ExitCode::SUCCESS
            }
            Err(why) => {
                eprintln!("{why}");
                ExitCode::FAILURE
            }
        };
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match command.as_str() {
            "forward" => forward(&options).await,
            "load" => load(&options).await,
            "burst" => burst(&options).await,
            "strangers" => strangers(&options).await,
            other => Err(format!("no command {other}")),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "usage:
  rt_p10_tunnel_load address
  rt_p10_tunnel_load generate --socket-dir DIR --count N
  rt_p10_tunnel_load bundle --socket-dir DIR --out FILE
  rt_p10_tunnel_load enroll --socket-dir DIR --fingerprint HEX
  rt_p10_tunnel_load forward --listen ADDR --to ADDR --out FILE
  rt_p10_tunnel_load load --tunnel ADDR[,ADDR] --arm S|L --rate R --warmup S --seconds S --out FILE
  rt_p10_tunnel_load burst --tunnel ADDR --arm S|L --n N --out FILE
  rt_p10_tunnel_load strangers --to ADDR --n N --ramp S --seconds S --probe ADDR --out FILE";

/// `--name value` pairs.
struct Options(BTreeMap<String, String>);

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let mut args = args.iter();
        while let Some(name) = args.next() {
            let Some(key) = name.strip_prefix("--") else {
                return Err(format!("{name} is not an option"));
            };
            let Some(value) = args.next() else {
                return Err(format!("{name} takes a value"));
            };
            if map.insert(key.to_owned(), value.clone()).is_some() {
                return Err(format!("{name} is given twice"));
            }
        }
        Ok(Self(map))
    }

    fn text(&self, name: &str) -> Result<&str, String> {
        self.0
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("--{name} is required"))
    }

    fn number(&self, name: &str) -> Result<u64, String> {
        let text = self.text(name)?;
        text.parse()
            .map_err(|_| format!("--{name} {text} is not a whole number"))
    }

    fn addresses(&self, name: &str) -> Result<Vec<SocketAddr>, String> {
        self.text(name)?
            .split(',')
            .map(|one| {
                one.parse()
                    .map_err(|_| format!("--{name}: {one} is not an address"))
            })
            .collect()
    }

    fn arm(&self) -> Result<Arm, String> {
        match self.text("arm")? {
            "S" => Ok(Arm::Small),
            "L" => Ok(Arm::Block),
            other => Err(format!("--arm {other} is neither S nor L")),
        }
    }

    fn out(&self) -> Result<Rows, String> {
        Rows::create(self.text("out")?)
    }
}

/// A file of rows, each flushed as it is written, so a killed command
/// keeps every row it wrote.
#[derive(Clone)]
struct Rows(Arc<Mutex<BufWriter<File>>>);

impl Rows {
    fn create(path: &str) -> Result<Self, String> {
        let file = File::create(path).map_err(|e| format!("{path}: {e}"))?;
        Ok(Self(Arc::new(Mutex::new(BufWriter::new(file)))))
    }

    fn line(&self, line: &str) -> Result<(), String> {
        let mut out = self
            .0
            .lock()
            .map_err(|_| "a writer panicked holding the rows".to_owned())?;
        writeln!(out, "{line}")
            .and_then(|()| out.flush())
            .map_err(|e| format!("a row: {e}"))
    }
}

/// Nanoseconds on the Unix epoch.
fn epoch_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos())
}

/// Nanoseconds from `start`.
fn since(start: Instant) -> u128 {
    start.elapsed().as_nanos()
}

/// A fixed xorshift stream: the same draws on every run.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

// ---------------------------------------------------------------- the owner's leg

/// How long the owner's leg may take to mine the blocks.
const GENERATE_WITHIN: Duration = Duration::from_secs(600);

/// How long any other owner's call may take.
const OWNER_WITHIN: Duration = Duration::from_secs(30);

/// The seed of the throwaway mining address: the armed start's coinbases
/// go to it, and nothing spends them.
const MINE_SEED: [u8; 64] = [0x52; 64];

/// The regtest daemon's owner's leg in `--socket-dir`.
fn owner(options: &Options) -> Result<LocalTarget, String> {
    let dir = std::path::Path::new(options.text("socket-dir")?);
    Ok(LocalTarget::test_override(
        Network::Regtest,
        &Instance::Default,
        Some(dir),
        None,
    ))
}

/// A full regtest address from [`MINE_SEED`]'s keys.
fn address() -> Result<String, String> {
    let network = shekyl_address::Network::Regtest;
    let keys = shekyl_crypto_pq::account::rederive_account(&MINE_SEED, network)
        .map_err(|e| format!("the address's keys: {e}"))?;
    shekyl_address::ShekylAddress::new(
        network,
        *keys.spend_pk.as_canonical_bytes(),
        *keys.view_pk.as_canonical_bytes(),
        [0; shekyl_address::MSG_SIGN_PK_LEN],
        keys.ml_kem_ek.to_vec(),
    )
    .encode()
    .map_err(|e| format!("the address: {e}"))
}

/// Mine `--count` blocks; the new tip.
fn generate(options: &Options) -> Result<String, String> {
    let count = options.number("count")?;
    let generated = owner(options)?
        .call::<DevBlockGenerate>(
            &GenerateCount {
                count: Count(count),
            },
            GENERATE_WITHIN,
        )
        .map_err(|e| format!("dev_block_generate: {e}"))?;
    Ok(generated.height.0.to_string())
}

/// Write the node's bundle to `--out`, as `rpc bundle show` prints it.
fn bundle(options: &Options) -> Result<String, String> {
    let out = options.text("out")?;
    let shown = owner(options)?
        .call::<RpcBundleShow>(&NoParams {}, OWNER_WITHIN)
        .map_err(|e| format!("rpc_bundle_show: {e}"))?;
    std::fs::write(out, bundle_text(&shown.bundle.0)).map_err(|e| format!("{out}: {e}"))?;
    Ok(out.to_owned())
}

/// Enroll `--fingerprint` with the `view` ceiling, as a wallet's tunnel is.
fn enroll(options: &Options) -> Result<String, String> {
    let fingerprint = options.text("fingerprint")?;
    owner(options)?
        .call::<RpcClientAdd>(
            &ClientCeiling {
                fingerprint: HashHex::from_hex(fingerprint)
                    .map_err(|e| format!("--fingerprint: {e}"))?,
                ceiling: vec![CeilingWord::View],
            },
            OWNER_WITHIN,
        )
        .map_err(|e| format!("rpc_client_add: {e}"))?;
    Ok(fingerprint.to_owned())
}

// ---------------------------------------------------------------- forward

/// Forward each connection on `--listen` to `--to`, writing an `open` row
/// as the upstream connect returns and a `close` row when either side ends.
async fn forward(options: &Options) -> Result<(), String> {
    let listen = options.text("listen")?;
    let to: SocketAddr = options
        .text("to")?
        .parse()
        .map_err(|_| "--to is not an address".to_owned())?;
    let rows = options.out()?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("--listen {listen}: {e}"))?;
    rows.line("# event\tconnection\tepoch_ns\tupstream_connect_ns")?;
    let mut next = 0_u64;
    loop {
        let (mut inbound, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        next += 1;
        let connection = next;
        let rows = rows.clone();
        tokio::spawn(async move {
            let dialing = Instant::now();
            let upstream = TcpStream::connect(to).await;
            let connect_ns = dialing.elapsed().as_nanos();
            let mut upstream = match upstream {
                Ok(upstream) => upstream,
                Err(e) => {
                    drop(rows.line(&format!(
                        "failed\t{connection}\t{}\t{connect_ns}\t{e}",
                        epoch_ns()
                    )));
                    return;
                }
            };
            drop(rows.line(&format!("open\t{connection}\t{}\t{connect_ns}", epoch_ns())));
            drop(tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await);
            drop(rows.line(&format!("close\t{connection}\t{}\t", epoch_ns())));
        });
    }
}

// ---------------------------------------------------------------- requests

/// The two registered arms.
#[derive(Clone, Copy)]
enum Arm {
    /// S: `chain_height`.
    Small,
    /// L: `block_show` of a block from 1 to [`BLOCKS`], as the refresh asks.
    Block,
}

/// The blocks the run mines before the series, which arm L reads.
const BLOCKS: u64 = 200;

/// A JSON-RPC call's body, built from the production request types.
fn call_body<M: RpcMethod>(id: u64, params: &M::Request) -> Result<String, String> {
    let params = serde_json::to_value(params).map_err(|e| format!("{}: {e}", M::NAME))?;
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": M::NAME,
        "params": params,
    });
    Ok(body.to_string())
}

/// Request `id` of `arm`, as one HTTP/1.1 POST that closes after its answer.
fn request(arm: Arm, id: u64, draws: &mut Stream) -> Result<Vec<u8>, String> {
    let body = match arm {
        Arm::Small => call_body::<ChainHeight>(id, &NoParams {})?,
        Arm::Block => {
            let height = draws.next() % BLOCKS + 1;
            // The refresh's own read (`engine/block_fetch.rs`).
            call_body::<BlockShow>(
                id,
                &BlockShowSelect(BlockSelect {
                    select: Selector::Height(Height(height)),
                    pow: false,
                    prune: Some(true),
                }),
            )?
        }
    };
    Ok(format!(
        "POST /json_rpc HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\n\
         connection: close\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes())
}

/// How one request ended (the registration's outcome classes).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    PoolFull,
    SessionCap,
    Other502,
    OtherStatus,
    Reset,
    Eof,
    Timeout,
    ConnectFailed,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::PoolFull => "pool_full",
            Self::SessionCap => "session_cap",
            Self::Other502 => "other_502",
            Self::OtherStatus => "other_status",
            Self::Reset => "reset",
            Self::Eof => "eof",
            Self::Timeout => "timeout",
            Self::ConnectFailed => "connect_failed",
        }
    }
}

/// The stamps of one request, in nanoseconds from the step's start; `None`
/// for a stamp it did not reach.
#[derive(Default)]
struct Stamps {
    connect_call: u128,
    connect_done: Option<u128>,
    written: Option<u128>,
    first_byte: Option<u128>,
    last_byte: Option<u128>,
}

/// The answer's status and body, once it has been read whole.
struct Answer {
    status: u16,
    body: String,
}

/// Read an HTTP/1.1 answer to its end. The tunnel closes after it, so the
/// end is the close; a close before the head and the whole body is `Eof`.
async fn read_answer(
    stream: &mut TcpStream,
    start: Instant,
    stamps: &mut Stamps,
) -> Result<Answer, Outcome> {
    let mut answer = Vec::new();
    let mut chunk = [0_u8; 16_384];
    loop {
        let read = stream.read(&mut chunk).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::ConnectionReset {
                Outcome::Reset
            } else {
                Outcome::Eof
            }
        })?;
        if read == 0 {
            break;
        }
        if stamps.first_byte.is_none() {
            stamps.first_byte = Some(since(start));
        }
        answer.extend_from_slice(&chunk[..read]);
    }
    stamps.last_byte = Some(since(start));
    let text = String::from_utf8_lossy(&answer);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err(Outcome::Eof);
    };
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or(Outcome::Eof)?;
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .ok_or(Outcome::Eof)?;
    if body.len() != length {
        return Err(Outcome::Eof);
    }
    Ok(Answer {
        status,
        body: body.to_owned(),
    })
}

/// What an answer was, by its status and, for a `502`, its sentence.
fn classify(answer: &Answer, sentences: &Sentences) -> (Outcome, String) {
    match answer.status {
        200 if answer.body.contains("\"result\"") => (Outcome::Ok, String::new()),
        502 if answer.body.contains(&sentences.pool_full) => (Outcome::PoolFull, String::new()),
        502 if answer.body.contains(&sentences.session_cap) => (Outcome::SessionCap, String::new()),
        502 => (Outcome::Other502, answer.body.replace(['\t', '\n'], " ")),
        _ => (
            Outcome::OtherStatus,
            format!(
                "{} {}",
                answer.status,
                answer.body.replace(['\t', '\n'], " ")
            ),
        ),
    }
}

/// The two faults' sentences, from the crate the tunnel answers with.
struct Sentences {
    pool_full: String,
    session_cap: String,
}

impl Sentences {
    fn new() -> Self {
        Self {
            pool_full: ChannelFault::PoolFull.to_string(),
            session_cap: ChannelFault::SessionCap.to_string(),
        }
    }
}

/// One request on a fresh connection to `tunnel`, bounded by `within`
/// from the call to `connect`.
async fn exchange(
    tunnel: SocketAddr,
    bytes: Vec<u8>,
    start: Instant,
    sentences: &Sentences,
    within: Duration,
) -> (Stamps, Outcome, String) {
    let mut stamps = Stamps {
        connect_call: since(start),
        ..Stamps::default()
    };
    let run = async {
        let mut stream = TcpStream::connect(tunnel)
            .await
            .map_err(|e| (Outcome::ConnectFailed, e.to_string()))?;
        stamps.connect_done = Some(since(start));
        stream.write_all(&bytes).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::ConnectionReset {
                (Outcome::Reset, String::new())
            } else {
                (Outcome::Eof, e.to_string())
            }
        })?;
        stamps.written = Some(since(start));
        let answer = read_answer(&mut stream, start, &mut stamps)
            .await
            .map_err(|outcome| (outcome, String::new()))?;
        Ok::<_, (Outcome, String)>(classify(&answer, sentences))
    };
    let ended = tokio::time::timeout(within, run).await;
    let (outcome, detail) = match ended {
        Ok(Ok(classified) | Err(classified)) => classified,
        Err(_) => (Outcome::Timeout, String::new()),
    };
    (stamps, outcome, detail)
}

/// A request row's columns.
const REQUEST_HEADER: &str = "# seq\tphase\ttunnel\tscheduled_ns\tconnect_call_ns\t\
                              connect_done_ns\twritten_ns\tfirst_byte_ns\tlast_byte_ns\t\
                              outcome\tdetail";

fn stamp(value: Option<u128>) -> String {
    value.map_or_else(|| "-".to_owned(), |ns| ns.to_string())
}

fn request_row(
    seq: u64,
    phase: &str,
    tunnel: usize,
    scheduled: u128,
    (stamps, outcome, detail): &(Stamps, Outcome, String),
) -> String {
    format!(
        "{seq}\t{phase}\t{tunnel}\t{scheduled}\t{}\t{}\t{}\t{}\t{}\t{}\t{detail}",
        stamps.connect_call,
        stamp(stamps.connect_done),
        stamp(stamps.written),
        stamp(stamps.first_byte),
        stamp(stamps.last_byte),
        outcome.name(),
    )
}

// ---------------------------------------------------------------- load

/// Open-loop arrivals at `--rate` per second for `--warmup` and then
/// `--seconds`, alternating across `--tunnel`'s addresses. A request is
/// sent on schedule whether or not earlier ones have ended.
async fn load(options: &Options) -> Result<(), String> {
    let tunnels = options.addresses("tunnel")?;
    let arm = options.arm()?;
    let rate = options.number("rate")?;
    let warmup = options.number("warmup")?;
    let seconds = options.number("seconds")?;
    if rate == 0 {
        return Err("--rate must be above 0".to_owned());
    }
    let rows = options.out()?;
    let sentences = Arc::new(Sentences::new());
    let total = rate * (warmup + seconds);
    let mut draws = Stream(SEED);
    let start = Instant::now();
    rows.line(&format!("# start\t{}", epoch_ns()))?;
    rows.line(REQUEST_HEADER)?;
    let mut tasks = Vec::new();
    for seq in 0..total {
        let due = Duration::from_nanos(seq.saturating_mul(1_000_000_000) / rate);
        tokio::time::sleep_until((start + due).into()).await;
        let index = usize::try_from(seq).unwrap_or(0) % tunnels.len();
        let tunnel = tunnels[index];
        let phase = if seq < rate * warmup {
            "warmup"
        } else {
            "read"
        };
        let bytes = request(arm, seq, &mut draws)?;
        let sentences = Arc::clone(&sentences);
        let rows = rows.clone();
        tasks.push(tokio::spawn(async move {
            let ended = exchange(tunnel, bytes, start, &sentences, CONSUMER_TIMEOUT).await;
            rows.line(&request_row(seq, phase, index, due.as_nanos(), &ended))
        }));
    }
    for task in tasks {
        task.await.map_err(|e| format!("a request's task: {e}"))??;
    }
    Ok(())
}

// ---------------------------------------------------------------- burst

/// `--n` connections to `--tunnel`, opened at the same instant.
async fn burst(options: &Options) -> Result<(), String> {
    let tunnel = options
        .addresses("tunnel")?
        .first()
        .copied()
        .ok_or("--tunnel names no address")?;
    let arm = options.arm()?;
    let n = options.number("n")?;
    let rows = options.out()?;
    let sentences = Arc::new(Sentences::new());
    let mut draws = Stream(SEED);
    let gate = Arc::new(tokio::sync::Barrier::new(
        usize::try_from(n).map_err(|_| "--n is too large")? + 1,
    ));
    let start = Instant::now();
    rows.line(&format!("# start\t{}", epoch_ns()))?;
    rows.line(REQUEST_HEADER)?;
    let mut tasks = Vec::new();
    for seq in 0..n {
        let bytes = request(arm, seq, &mut draws)?;
        let (gate, sentences, rows) = (Arc::clone(&gate), Arc::clone(&sentences), rows.clone());
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            let ended = exchange(tunnel, bytes, start, &sentences, CONSUMER_TIMEOUT).await;
            rows.line(&request_row(seq, "burst", 0, 0, &ended))
        }));
    }
    gate.wait().await;
    for task in tasks {
        task.await.map_err(|e| format!("a request's task: {e}"))??;
    }
    Ok(())
}

// ---------------------------------------------------------------- strangers

/// What a stranger sends once connected.
#[derive(Clone, Copy)]
enum Stranger {
    /// Nothing.
    Silent,
    /// The first [`PARTIAL_LEN`] bytes of a message 1, then nothing.
    Partial,
    /// A whole message 1's length of bytes that are not one.
    Garbage,
}

/// Hold `--n` connections to the daemon's channel port at `--to`, redialing
/// each as the daemon closes it, for `--ramp` and then `--seconds`; each
/// second, write how many are held, the redials so far, and one enrolled
/// probe through `--probe`.
async fn strangers(options: &Options) -> Result<(), String> {
    let to: SocketAddr = options
        .text("to")?
        .parse()
        .map_err(|_| "--to is not an address".to_owned())?;
    let probe = options
        .addresses("probe")?
        .first()
        .copied()
        .ok_or("--probe names no address")?;
    let n = options.number("n")?;
    let ramp = options.number("ramp")?;
    let seconds = options.number("seconds")?;
    let rows = options.out()?;
    let held = Arc::new(AtomicUsize::new(0));
    let redials = Arc::new(AtomicU64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let mut garbage = vec![0_u8; MESSAGE1_WIRE_LEN];
    let mut draws = Stream(SEED);
    for byte in &mut garbage {
        *byte = draws.next().to_le_bytes()[0];
    }
    let garbage = Arc::new(garbage);
    let mut holders = Vec::new();
    for i in 0..n {
        let kind = match (i % 2, (i / 2) % 2) {
            (0, _) => Stranger::Silent,
            (_, 0) => Stranger::Partial,
            _ => Stranger::Garbage,
        };
        let (held, redials, refused, garbage) = (
            Arc::clone(&held),
            Arc::clone(&redials),
            Arc::clone(&refused),
            Arc::clone(&garbage),
        );
        holders.push(tokio::spawn(async move {
            loop {
                let Ok(mut stream) = TcpStream::connect(to).await else {
                    refused.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                held.fetch_add(1, Ordering::Relaxed);
                let sent = match kind {
                    Stranger::Silent => Ok(()),
                    Stranger::Partial => stream.write_all(&garbage[..PARTIAL_LEN]).await,
                    Stranger::Garbage => stream.write_all(&garbage).await,
                };
                if sent.is_ok() {
                    let mut sink = [0_u8; 256];
                    while matches!(stream.read(&mut sink).await, Ok(read) if read > 0) {}
                }
                held.fetch_sub(1, Ordering::Relaxed);
                redials.fetch_add(1, Ordering::Relaxed);
            }
        }));
        // The ramp: the holders start spread across it.
        if ramp > 0 {
            tokio::time::sleep(Duration::from_millis(ramp * 1_000 / n.max(1))).await;
        }
    }
    let sentences = Sentences::new();
    let start = Instant::now();
    rows.line(&format!("# start\t{}", epoch_ns()))?;
    rows.line("# second\theld\tredials\trefused\tprobe_outcome\tprobe_ns\tdetail")?;
    let mut draws = Stream(SEED);
    for second in 0..seconds {
        tokio::time::sleep_until((start + Duration::from_secs(second)).into()).await;
        let asked = Instant::now();
        let bytes = request(Arm::Small, second, &mut draws)?;
        let (_, outcome, detail) = exchange(probe, bytes, asked, &sentences, PROBE_TIMEOUT).await;
        rows.line(&format!(
            "{second}\t{}\t{}\t{}\t{}\t{}\t{detail}",
            held.load(Ordering::Relaxed),
            redials.load(Ordering::Relaxed),
            refused.load(Ordering::Relaxed),
            outcome.name(),
            asked.elapsed().as_nanos(),
        ))?;
    }
    for holder in holders {
        holder.abort();
    }
    Ok(())
}
