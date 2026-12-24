# `RT-P10`: the tunnel's pool under load, against the floor device. Registration of 2026-12-11

**State of this record: registered; two floor runs were read, at
`31270a1f6f` and `d5dcc8923a`, each before an amendment below; a fresh run
at the commit carrying the 2026-12-24 amendment is the registered one; no
result is entered.** Results are added
under "Results"; "Registered before the run" is not edited afterwards. An
amendment made before any registered result is read is dated and says
what changed.

## The question

`RPC_CHANNEL.md` §8 sizes the tunnel's pool by two Assumptions (Rick,
2026-11-15): at most `SESSIONS_PER_CLIENT` (4) sessions, the daemon's
per-key cap, and extra sessions closed after `EXTRA_SESSION_IDLE` (30 s).
This probe asks whether they are the right size under load (§13's RT-P10
row). It also measures what a held connection costs the daemon, which
`rpc-connections-max` (IG-Q12, shipping the inherited 25) needs before a
share can be ruled.

The pass lines were ruled on 2026-12-10, and the wait's place on
2026-12-11: a local connection beyond the cap waits in the kernel's accept
queue and is never closed (§8, #1800). So a consumer's wait is measured
from its own connect.

## Grounding

- No planning load figure exists. RT-P5 measured message sizes, not
  rates, and no document names a request rate that a tunnel consumer
  generates. The pass lines are relative to the floor device's own
  capacity, not to an invented rate.
- The tunnel takes a place before it accepts, and each place lends one
  pool session (`shekyl-rpc-tunnel/src/serve.rs`). With 4 places and a
  pool of 4, a lend waits only while a session it was given is being
  closed. A consumer beyond the 4 waits before `accept`, in the listener's
  backlog (tokio's `TcpListener::bind`, 1,024). Its connect returns at
  once, and its request sits unread until a place frees.
- The daemon refuses a key's fifth session with `bound.sessions`
  (`ChannelFault::SessionCap`). An arm with more sessions needs no test
  seam: two enrolled keys and two tunnels, with the load split between
  them, give the daemon 8 sessions.
- `rpc-connections-max` is the daemon's only cap on the channel listener
  (`ConnLimits::checked(max, 0, 0)`, `shekyl-daemon-rpc/src/run.rs`). It is
  an operator option, so the stranger step can set it without a seam.
- A refused request is answered `502` with the fault's sentence
  (`serve.rs`). The driver tells `PoolFull` and `SessionCap` apart by
  comparing the body with `ChannelFault::PoolFull.to_string()` and
  `ChannelFault::SessionCap.to_string()`, built from the crate. It copies
  no string.
- The wallet's refresh reads each block with `block_show` (RT-P5,
  2026-11-15). The channel pads each response to its class (RT-O6, F1):
  a response above 512 bytes travels as one 16,384-byte record, whatever
  the block holds.

## Registered before the run

*Amended twice after a floor run was read, each time before any result was
entered here. 2026-12-11, after the run at `31270a1f6f`: the forwarder sets
`TCP_NODELAY` and reads up to twice the largest record class, because that
run's arm L measured the forwarder's Nagle hold, not the tunnel.
2026-12-12, after the run at `d5dcc8923a`, from review of the instrument:
- the forwarder stamps a client write at its first read, and a read within
  `MESSAGE1_DEADLINE` of the client's last continues it;
- the forwarder stamps each read under its connection's lock, so the two
  directions note their reads in order;
- a request's last byte is its last read;
- each stranger file carries `# ramp`, and the memory before the strangers
  is the second before it;
- the sampler and under-voltage gates also cover the churn series, the
  bursts, the stranger steps from before their ramp and the dry run's wait;
- pass lines 3 and 4 read the two-key steps, and line 4 the churn series;
- in a series with no knee, the summary's lines 3 and 4 read the steps up
  to 500 requests per second, as registered, not up to the top rate;
- the summary refuses an incomplete capture.

Read by the amended summary, the run at `d5dcc8923a` gives the same
verdict on every line. Neither of its arms reached a knee, so its lines 3
and 4 now leave out the 1000/s step, which opened no session and failed no
request. That run wrote no `# ramp`, so for that reading one
was placed 10 s before each stranger step's start (5 s in the dry run).*

*Amended 2026-12-24, before any result is entered (Rick, 2026-12-24: run
it fresh at current `dev`, on the v2 channel). What changes:*
- *The subject is the commit carrying this amendment. Since the
  registration the channel's prologue became `shekyl/rpc-channel-v2`, and
  a node sends a progress record once a call has run `PROGRESS_INTERVAL`
  (30 s) with no answer begun (`RPC_CHANNEL.md` `RT-O38`). The instrument
  and the summary are unchanged. A progress record is a third thing the
  node writes, beside an answer and a close. It comes after the tunnel's
  record is whole, so no stamp the forwarder takes moves. The consumer's
  timeout is also 30 s, counted from its connect, so a request whose call
  lasts that long ends `timeout`, and line 4 allows none at or below the
  knee.*
- *The earlier two floor runs are not attempts of this run. At most two
  registered attempts are made from here, after a dry run.*
- *The floor device is a fleet Raspberry Pi 4 Model B (8 GB), which runs
  no standing testnet daemon. Every Pi 4 in the fleet is a floor device
  (Rick, 2026-12-23), and the results name which one by its model, memory
  and kernel. So steps 2 and 4 of the order on the claim fall away, and
  the handshake cell runs on a device that is otherwise idle. The
  2026-10-20 capture ran beside a testnet daemon. An idle device reads no
  higher than a busy one, so a figure at or below the constant here shows
  the pinned compiler did not raise the cost, and does not repeat the
  2026-10-20 reading beside a running node. The results say so beside the
  figure.*
- *The floor device has no `chronyc`; its clock offset is read with
  `timedatectl timesync-status`, which the run script already falls back
  to.*

**Subject.** `shekyl-rpc-tunnel` and `shekyld` at the commit carrying this
registration, which includes #1800 (the tunnel takes a place before it
accepts). Both are built with `cargo build --release --locked` under the
pinned toolchain (1.97.1), from a fresh clone of that commit, on the client
host: the tunnel, the driver and the daemon for that host (its daemon
prepares the chain), and the daemon and the driver for the floor device,
cross-built for aarch64. The workspace sets no
target CPU, so the cross build is the code a native build makes, without
hours of building on the device.
- The daemon runs on the floor device, unpinned, as the login account:
  regtest, `--config-file none`, `--clearnet off`, `--tor off`, its own
  data directory and log file, the channel listener on the Foundation LAN
  (`rpc-listen`), and its owner's socket in a private directory of the run
  (`rpc-socket-dir`). A session directory is removed when the login that
  made it ends, and the run starts the daemon from a login that does.
  `rpc-connections-max` is the default 25, except in the stranger step's
  raised pass.
- The tunnels and the driver run on the **client host**, a build VM on the
  Foundation LAN with 16 vCPUs, which no other lane claims during the run.

**The chain and the enrollment** are prepared on the client host, with
that host's build of the same commit. The daemon is started there once
armed: `--dev-rpc`, `--dev-difficulty 1` and the driver's throwaway
regtest `mine-address`. The difficulty lever is needed because a chain's
first blocks are mined at the DAA's genesis difficulty, 400. Even at
difficulty one, 200 blocks took about 8 minutes on a build VM in the
rehearsal, and mining is not what this probe measures. Through the
owner's leg, the driver then:
- mines 200 blocks (`generate`, `dev_block_generate`);
- writes the node's bundle (`bundle`);
- enrolls each tunnel's key, made on the client host with
  `--rpc-key-create`, with the `view` ceiling, as a wallet's tunnel is
  enrolled (`enroll`).

The daemon is then stopped, and its data directory is copied whole to the
floor device: the chain, the node's keys and the enrolled clients. Every
measured start is on the floor device, on that data directory, with no
`dev-*` option and no mining address, so the daemon under load runs no
lever and no miner. Arm L reads those blocks.

**The instrument.** `rust/shekyl-rpc-tunnel/examples/rt_p10_tunnel_load.rs`,
a dev-only example with no production code beside it. Four commands
prepare the daemon through its owner's leg in the run's socket
directory:
- `address` prints the throwaway mining address, from a fixed seed;
- `generate` mines the blocks;
- `bundle` writes the node's bundle, as `rpc bundle show` prints it;
- `enroll` enrolls a tunnel's key.

Four more measure:
- **`forward`** sits between one tunnel and the daemon: a TCP forwarder on
  the client host's loopback, configured as that tunnel's daemon address.
  Each connection it accepts is one session opened, and so one daemon
  handshake. It writes a row when each connection opens and when it
  closes, so a session opened between two samples is still counted. The
  close row carries the session's last byte, either way, before the
  tunnel's last write began: a session the pool closes ends with the
  tunnel's close record and the node's answering one, and neither is the
  session's use. A write is stamped at its first read. TCP can split a
  record across reads, and a read that follows the tunnel's own byte by
  less than `MESSAGE1_DEADLINE` (4 s, the read stall both ends give a
  channel stream, past which it closes a stalled record) continues the write. A read of the node's bytes ends
  it: the node writes only in answer to a whole record, or to close the
  session, so none of its bytes fall inside a tunnel's record. A silence inside a connection of at least `EXTRA_SESSION_IDLE`
  that the tunnel's next write ends is an `idle` row, with its first and
  last times. Both are read on the monotonic clock and written on the
  epoch. A forwarder serves one tunnel, so the two-key arm's opens are
  counted per key. The hop adds a loopback copy each way; both arms carry
  it. Both of its sockets set `TCP_NODELAY`, and each read takes up to
  twice the largest record class, so a record the node writes whole is
  relayed whole. Without them, a record a read splits leaves its tail behind
  Nagle until the tunnel's delayed ACK, about 40 ms, and arm L measures
  the forwarder.
- **`load`** offers open-loop, fixed-rate arrivals. Each request is a new
  loopback TCP connection to a tunnel, with `Connection: close`, carrying
  one JSON-RPC call. Each request is stamped, in nanoseconds from the
  step's start, at:
  - its scheduled time;
  - the call to `connect`;
  - `connect` returning;
  - the request written;
  - the answer's first byte;
  - its last byte.

  Every exchange is bounded by the **consumer's timeout, 30 s** from the
  call to `connect`. Each request has one outcome:
  - `ok`: a `200` with a JSON-RPC result;
  - `pool_full` or `session_cap`: a `502` with that fault's sentence;
  - `other_502`: any other `502`, with its sentence kept;
  - `other_status`: any status other than `200` and `502`;
  - `reset`: the connection was reset;
  - `eof`: it was closed before a whole answer;
  - `timeout`: the consumer's timeout ran out;
  - `connect_failed`, with the error kept.

  A request that does not end `ok` is never retried. With two tunnels,
  arrivals alternate between them. The driver runs with its descriptor
  limit raised to 65,536, recorded with the conditions, so that its own
  limit does not refuse a `connect` at 1,000 requests per second with a
  30 s timeout.
- **`burst`** opens N connections to one tunnel at the same instant, each
  carrying one request, and stamps and classifies each as `load` does.
- **`strangers`** holds N connections to the daemon's channel port from
  the client host. Half are silent. Half send a partial or garbage
  message 1: alternately the first 1,000 bytes and then nothing, or 2,336
  bytes that are not a message 1 (a full message 1 that fails). The bytes
  come from a fixed xorshift stream, so every run sends the same ones. The daemon closes each
  within `MESSAGE1_DEADLINE`. The driver redials a closed one at once, so
  N are held throughout. Each second it records how many it holds and how
  many redials it made. It also sends one **enrolled probe** through a
  tunnel (`chain_height`), and records whether it was answered `ok` and
  its latency. It stamps the epoch before the first stranger dials, so
  the daemon's memory in the second before the strangers arrive is read.

**The samplers** take each sample at the middle of a whole epoch second,
on deadlines counted from their start, so no second is skipped or taken
twice.

**The floor device's sampler** is one shell loop that does no other work,
run as root with `sudo` once for the whole series: the hardened daemon is
not dumpable, so its own account cannot list its descriptors. It follows
the daemon's pid file across the series' restarts and reads `shekyld`
each second:
- CPU from `/proc/<pid>/stat`, utime + stime;
- resident memory from `/proc/<pid>/status`, `VmRSS`;
- open descriptors as the entries of `/proc/<pid>/fd`.

A second where the count cannot be read is recorded as unread, never as
zero, and voids the step.

**The client host's sampler** reads, each second, the host's busy share
from `/proc/stat` and each tunnel's CPU from its `/proc/<pid>/stat`, in
thousandths of one core, or `-` while that tunnel is not running.

Each host's offset from its time source (`chronyc tracking`) is recorded
at the start and the end, so the two clocks can be read against each
other. A step's window is on the client host's clock.

**Arms.**
- **S, a small read:** `chain_height`.
- **L, a block read as the refresh makes it:** `block_show` of a block at
  a height from 1 to 200, built from the production request types as the
  refresh builds it (`pow` off, `prune` on). The heights come from the
  same fixed stream, so every run asks for the same blocks. Its response travels as one
  16,384-byte record. The daemon's work for a block that carries
  transactions is larger than for a regtest block, and this probe does
  not measure it.

**The steps.** For each arm, offered rates rise through 1, 2, 5, 10, 20,
50, 100, 200, 500 and 1,000 requests per second. Each step runs 60 s after
a 15 s warm-up, and only the 60 s are read. The **knee** is the first step
whose served rate is below 95 % of the offered rate; a request counts as
served when it ends `ok` within its step. The run script reads each step
with the summary's own functions to find it. The series stops two steps
past the knee. Each arm then runs one more step at **half the knee rate**,
rounded down to a whole rate, for pass line 2. If no step reaches the
knee, there is no knee, and that is reported; the series then reads
500 requests per second as its knee, so the half-knee step runs at 250
and the two-key arm at 500 and 200.

**The two-key arm.** The knee step and the step below it are repeated
with two enrolled keys, two tunnels and two forwarders, giving the daemon
8 sessions. Arrivals alternate between the tunnels.

**The churn series.** Arm S, at half the knee rate. A first 30 s burst
fills the pool and is not read. Each cycle is then an idle gap followed
by a 30 s burst, and the burst's opens are that gap's reopens. The gaps
are 10, 20, 29, 31, 45 and 60 s, three cycles of each, in that order,
timed on the client host from the end of the previous burst. Each
cycle's gap **as run** is read from the capture: from the previous
burst's last answer to this burst's first `connect`. The first cycle's
predecessor is the unread fill, so its gap is the registered one.

**The burst step** (Rick, 2026-12-11). On one tunnel, bursts of 5, 8 and
16 connections opened at once, three of each. One set runs on a pool idle
for 60 s and one on a warm pool, during arm S at the step below the knee.

**The stranger step** (Rick, 2026-12-10). N = 25, 50, 100 and 200, each
held for 60 s after a 10 s ramp, with an enrolled probe each second.
Before each N, one request goes through the tunnel, so the enrolled
client holds its session when the strangers arrive, as a running wallet
does.
- **Raised pass:** the daemon runs with `--rpc-connections-max 256`, so
  that every N is held and its cost is measured.
- **Default pass:** N = 25 and N = 50 again at the default 25. This shows
  what the shipped cap does to the enrolled probe.

**On the same claim, first: `handshake_daemon_cpu_ns` at the pinned
compiler** (ruled 2026-12-10). The ledger row is stale only because the
toolchain moved to rustc 1.97.1 (`71b51abfaa`). Its capture is
`rt_p6_mac1_stranger_20261020`, at `5db6eeda8f`, built with 1.94.0.
- **Subject.** `shekyl-rpc-channel`'s handshake at the commit carrying
  this registration, built in release on the floor device from a
  clone of the same commit.
- **Instrument, counts, statistics, gates and conditions** are those of
  `rt_p6_mac1_stranger_20261020.md`, unchanged:
  - the instrument is `examples/rt_p6_handshake_cost.rs`, with honest,
    `tag_flipped` and `no_bundle` message 1s;
  - 200 warm-ups, then 10,000 of each;
  - the summary is `scripts/bench/rt_p6_summary.py`, which reads the
    mac1 shape from the capture's message 1 kinds;
  - the gates are the harness's assertions, the under-voltage alarm clear,
    and at least 99 % of the run at the top clock;
  - pinned to core 3, with at most two registered attempts.
- **The rule for the constant** is the registered one, unchanged. If this
  run's 99th percentile of the daemon's whole handshake is above
  2,163.8 µs, `HANDSHAKE_DAEMON_CPU_NANOS` moves to it; if not, the
  constant stays. Either way the ledger row is captured again on this run
  and becomes current at 1.97.1.
- **Captures:** `docs/benchmarks/rt_p6_mac1_stranger_<date>_captures/`,
  in the 2026-10-20 shape, in this pull request.

**Order on the claim.**
1. The handshake cell runs with the standing testnet daemon running and
   its CPU recorded, as on 2026-10-20.
2. The testnet daemon is stopped through its service.
3. The load series runs: arm S, arm L, the two-key arm, the churn series,
   the burst step, then the stranger step's raised pass and its default
   pass.
4. The testnet daemon is started through its service, and its rejoin is
   recorded.

## Pass lines (ruled 2026-12-10; each names what it revisits)

1. **Capacity, `SESSIONS_PER_CLIENT`.** At the knee, the two-key arm serves
   at most 10 % more than the one-key arm. If it serves more, the pool caps
   throughput below what the device gives, and the constant is raised.
   - This line counts only if the client host stays below saturation at
     the knee step in both arms. **Below saturation** means the host's
     busy share is under 80 % of its cores in every second of the step.
   - If it is not, the step is repeated with each tunnel and its share of
     the driver on its own build VM.
2. **Wait, `SESSIONS_PER_CLIENT`.** At half the knee rate, the 99th
   percentile of the wait is below one session open. Each figure is
   defined as follows.
   - **The wait** is a request's time from its call to `connect` to its
     answer's last byte, less the arm's median of the same time at
     1 request per second. That median is the exchange with no queue.
   - **One session open** is the handshake cell's 99th percentile of the
     daemon's whole handshake, plus two LAN round trips. A round trip is
     the median of the forwarders' connect times to the daemon over the
     whole run. A warm step opens no session, so it has none of its own.
3. **Churn, `EXTRA_SESSION_IDLE`.**
   - After the warm-up, the steady steps open no session beyond the pool's
     first fill: the forwarder counts nothing new. The steady steps are the
     one-key and two-key steps at or below the knee.
   - In the churn series, the pool's extra sessions close on their own
     idle, measured from each session's last byte (Rick, 2026-12-11). The
     series runs on tunnel 0, from the fill's last answer to the first
     idle burst's first `connect`. The kept session never closes for
     idle and the role moves between sessions, so each half excludes it
     by what the forwarder's rows show:
     - **(a)** no session closes before 30 s of its own idle;
     - **(b)** every extra idle for 30 s plus one sweep has closed. No
       close comes after more than that limit of its own idle; no two
       sessions are silent past it at once; and after each gap as run
       longer than it, at most one session is open when the next burst
       begins, and again at the first idle burst. The limit is
       `EXTRA_SESSION_IDLE`, plus the pool upkeep's tick (1 s), plus one
       session open. The open is there because the forwarder sees the last
       byte before the pool parks the session, and an upkeep round that
       reopens the kept session takes one open.

     A series in which no session closed has no extra session to judge:
     both halves read NOT COUNTED unless (b) fails.
   - In each gap-and-burst cycle, the reopen cost is at most 1 % of one
     daemon core. The cost is the sessions opened in the cycle's burst
     times the handshake cell's daemon 99th percentile, over the cycle's
     length (the gap as run plus 30 s).
4. **Failures.**
   - No request ends other than `ok` at or below the knee: the one-key and
     two-key steps there, and the churn series, which runs at half the
     knee rate.
   - Above the knee, every outcome is counted by class and never retried.
     `pool_full` and `session_cap` are counted separately.
   - **Any `session_cap` at any rate fails the run.**
5. **Resets** (Rick, 2026-12-11). Every burst of 5 or more concurrent
   connections shows zero `reset` and zero `eof`.

The stranger step has no pass line. It records memory, descriptors and
the enrolled probe at each N, beside the daemon's memory in the second
before that N's strangers arrive. The memory share is ruled from those
results (Rick, 2026-12-10).

**Statistics.** Nearest-rank median, 90th and 99th percentiles and maximum
of each interval, by `scripts/bench/rt_p10_summary.py`. The script refuses
a capture of any other shape, checks the gates, and reads each pass line.
It reports a void run as VOID and reads no line from it. For each step it
also reports the daemon's CPU and each tunnel's mean CPU over the read
window, in thousandths of one core, beside the client host's busiest
second (Rick, 2026-12-10: the tunnel's and the client host's CPU per
step).

**Gates.** A step is void if:
- at 1 request per second, fewer than all of its requests end `ok`;
- any sampler second is unread, or the floor device's under-voltage alarm
  is raised or cannot be read, in a load step's read window, the churn
  series from the fill's last answer to the first idle burst, a burst, or
  a stranger step from the second before its ramp (and, in the dry run,
  the wait after its burst);
- a load step's tunnel has a client second without its CPU, which the
  step reports;
- the forwarder saw no connection where a request ended `ok`, which shows
  the tunnel did not go through it; or
- a `connect` was refused by the driver's own descriptor limit
  (`os error 24`), which is the instrument failing, not the tunnel. This
  gate also covers the churn and burst steps.

A void step is run again once. Two void runs of the same step void the
attempt.

**Conditions recorded at the start and the end:** the floor device's
load, temperature, governor and under-voltage alarm, and whether its
testnet daemon is active; the client host's load and the driver's
descriptor limit; each host's clock offset; and the LAN round trip
read by the forwarders.

**The capture's layout.** One directory per attempt, which the summary
reads and refuses in any other shape:
- `S/<rate>.tsv` and `L/<rate>.tsv`: the one-key steps' request rows,
  the half-knee step among them;
- `S2/<rate>.tsv` and `L2/<rate>.tsv`: the two-key arm's;
- `churn/gap<g>_<k>.tsv`, `burst/<idle|warm>_<n>_<k>.tsv` and
  `strangers/<raised|default>_<n>.tsv`, each stranger file with a `# ramp`
  line, the epoch before its first stranger dials, before its `# start`;
- `forward_0.tsv` and `forward_1.tsv`: the two forwarders' rows for the
  whole series, each the event (`open`, `idle` or `close`), the
  connection, the epoch time, the upstream connect's time on an `open`,
  and on an `idle` or a `close` the last byte before it;
- `floor.tsv`: the floor device's sampler, each second the epoch time,
  CPU ticks, `VmRSS` in kB, descriptors or `unread`, and
  `vcgencmd get_throttled`;
- `client.tsv`: the client host's sampler, each second the epoch time,
  the busy share in thousandths, and tunnel 0's and tunnel 1's CPU in
  thousandths of one core, or `-`;
- `clk_tck`: the floor device's clock ticks per second;
- `handshake_p99_ns`: the handshake cell's daemon 99th percentile.

A forwarder's failed upstream connect, or a socket option it cannot set, makes the capture refused.
So does a missing step or cell: a one-key series that does not reach two
steps past the knee, a two-key, churn, burst or stranger cell the steps
above name and the capture lacks, or a file whose requests by phase are
not its rate times its window (N for a burst; each second of the read
for a stranger step).

**Captures:** `docs/benchmarks/rt_p10_tunnel_pool_load_<date>_captures/`.
They hold that directory, the summary, the conditions, the scripts that
drove the series, and `SHA256SUMS`. The scripts take every host and
address as an argument, so the copy names none.

Addresses are recorded as their roles ("the floor device", "the client
host").

**What this does not measure.**
- An onion leg: the tunnel's daemon is reached over the LAN only.
- A consumer that keeps HTTP connections alive.
- The daemon's work on a block that carries transactions.
- Another lane's load on the daemon.

**Dry run, then the registered run.** The dry run is arm S at 1 and
2 requests per second, each a 5 s warm-up and a 15 s read; one burst of 5
on an idle pool; 60 s with no request, in which the burst's extra
sessions close; and the stranger step at N = 25 under the default cap
for 15 s, after a 5 s ramp. Its capture has the layout's `S/`, `burst/`
and `strangers/` entries for those steps, `forward_0.tsv`, `floor.tsv`,
`client.tsv` and `clk_tck`. It runs through the same commands, and the
summary reads it with `--dry`: the gates, any `session_cap`, line 5, and
line 3's two halves on the burst's extra sessions, from the burst's first
`connect` to the strangers' start. The dry run has no handshake cell, so
its limit's open is two round trips. It reads no other line. The dry run is recorded here. The registered run follows under the
claim, with fresh output directories and a fresh daemon data directory.
At most two registered attempts are made. A void attempt is recorded with
its cause, the cause is fixed, and the second runs under the same lines.
