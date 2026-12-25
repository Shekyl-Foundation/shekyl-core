# `RT-P10`: the tunnel's pool under load, against the floor device. Registration of 2026-12-11

**State of this record: run 2026-12-24, and the results are entered.** The
handshake cell was read at `531dbe7b40`. The load series was read at
`21a3e847e5`, after a fault in the load driver set the first two attempts
aside; that fault and the amendment that followed are at the end of this
record. Results are added
under "Results"; "Registered before the run" is not edited afterwards. An
amendment made before any registered result is read is dated and says
what changed.

## The question

`RPC_CHANNEL.md` §8 sizes the tunnel's pool by two Assumptions (Rick,
2026-11-15): at most `SESSIONS_PER_CLIENT` (4) sessions, the daemon's
per-key cap, and extra sessions closed after `EXTRA_SESSION_IDLE` (30 s).
This probe asks whether they are the right size under load (§13's RT-P10
row). It also measures what a held connection costs the daemon, which
`rpc-connections-max` (IG-Q12, then shipping an inherited 25) needed
before its default could be derived.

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
results (Rick, 2026-12-10). **Ruled 2026-12-24:** the default is
`default_connection_cap` (`RPC_CHANNEL.md` §6.3).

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

## Results (2026-12-24)

**What was run.** The handshake cell, once, at `531dbe7b40`. Two attempts
at the load series at the same commit, both set aside for a fault in the
load driver ("The first two attempts, and the driver's fault", below). The
load series again at `21a3e847e5`, the commit carrying the amendment that
fixed the driver: one dry run and one registered attempt, 10:42Z to
11:54Z. That attempt is the one read here. No gate voided any of its
steps, so no second attempt was made.

**Subject and hosts.** Both commits are on the v2 channel. Between them
the daemon's handshake charge went from 2,163.8 to 2,418.3 µs, which is
the cell's result below, and the driver was fixed; nothing else the daemon
or the tunnel is built from differs. The floor
device is a Raspberry Pi 4
Model B Rev 1.4 (8 GB, kernel 6.8.0-1068-raspi, rustc 1.97.1), with no
other work on it. The client host is a 16-core build VM (Xeon E5-4650 v4,
32 GB, kernel 6.12.117), with no other work on it during the attempt read
here. The daemon and the load driver for the floor
device were cross-built on the client host from a clone of the subject;
the handshake harness was built on the floor device.
Captures: [`rt_p10_tunnel_pool_load_20261224_captures/`](rt_p10_tunnel_pool_load_20261224_captures/),
where `rerun/` is the attempt read here (`run.tar.xz`, its summary, both
hosts' conditions and step logs) and `rerun_dry/` its dry run, and
[`rt_p6_mac1_stranger_20261224_captures/`](rt_p6_mac1_stranger_20261224_captures/).

**Conditions.** The under-voltage alarm read 0 at every sample of every
step. The floor device's temperature was 67 °C at the attempt's start and
75 °C at its end, its load average 0.13 at the start, its governor
`ondemand`, its testnet daemon not running. The client host's busiest
second was 20.8 % of its cores. The forwarders' median connect to the
daemon, the line's round trip, was 0.536 ms.

**The driver held its schedule.** In the read windows of all 26 load
steps, 340,560 requests, the driver called `connect` at most 6.6 ms after
a request's scheduled time, against the gate's 20 ms. No request waited
one second in `connect`, at any rate.

### The handshake cell

The registered cell of `rt_p6_mac1_stranger_20261020.md`, run first on
the claim, built on the floor device from a clone of the subject with
rustc 1.97.1: 200 warm-ups, then 10,000 of each message 1 kind, pinned to
core 3. Its gates are met: the harness's assertions held, the
under-voltage alarm read 0, and 99.81 % of the registered cell ran at the
top clock (8,370 of 8,386 ticks at 1.8 GHz). Temperature 68 °C before and
74 °C after. One registered attempt.

| Daemon, whole handshake, CPU µs | Median | p90 | p99 | Max |
|---|---:|---:|---:|---:|
| This cell (1.97.1, this device, idle) | 2,170.7 | 2,191.3 | **2,418.3** | 2,775.2 |
| 2026-10-20 (1.94.0, the earlier device, beside a testnet daemon) | 2,132.3 | 2,140.5 | 2,163.8 | 2,652.2 |

A message 1 with a valid mac1 and a broken tag costs the daemon 825.3 µs
at the 99th percentile (807.8 µs in `read_message1`), and one without the
bundle 38.9 µs, refused at mac1.

**The 99th percentile is above 2,163.8 µs, so by the registered rule
`HANDSHAKE_DAEMON_CPU_NANOS` moves to 2,418,300.** A quarter of a core
then admits 103 handshakes a second and 103 at once, where it admitted
115, and the replay window follows it. The ledger row
`handshake_daemon_cpu_ns` is current on this capture.

**A diagnostic, not a registered cell, says the rise is the device and
not the compiler.** After the first two load attempts, on the same device and core,
each run 10,000 handshakes at 99.9 % of the top clock
(`rt_p6_mac1_stranger_20261224_captures/diagnostic/`):

| Build | Median | p99 |
|---|---:|---:|
| The subject, 1.97.1, run again | 2,171.6 | 2,422.9 |
| The subject, 1.97.1, run a third time | 2,169.5 | 2,416.0 |
| `5db6eeda8f` (the 2026-10-20 subject), 1.94.0 | 2,156.5 | 2,413.9 |
| `5db6eeda8f`, 1.94.0, run again | 2,159.2 | 2,310.7 |

The 2026-10-20 build reads 2,310.7 to 2,413.9 µs here, against 2,163.8 µs
on the device that ran it then. The medians are within 2 % across both
devices and both compilers; the tail is what differs. The amendment's
expectation, that an idle device reads no higher than a busy one, did not
hold across two devices. The constant takes the higher reading, which
admits fewer handshakes.

### The load series

Neither arm reached a knee: both served every rate offered, up to
1,000 requests a second (999.95/s in each arm), with no request ending
other than `ok` at any rate. So the steps the lines name "at the knee"
are read at 500/s and "half the knee" at 250/s, as registered for a
series with no knee. The copy of `client.sh` that ran this capture called
`load_step` without the step's counts, so that check exited and `arm`
logged no knee on the failure. The served rates are the reading the log
names: every step, including 1,000 a second, served at least 95 % of its
rate. The committed script passes the counts and reads `below_knee_share`.

| Step | Served /s | Exchange p99 ms | Opens in read | Daemon CPU ‰ | Tunnel CPU ‰ | Client busy max ‰ |
|---|---:|---:|---:|---:|---:|---:|
| S 1/s | 1.00 | 4.609 | 0 | 2 | 1 | 3 |
| S 10/s | 10.00 | 2.872 | 0 | 13 | 10 | 4 |
| S 50/s | 50.00 | 2.478 | 0 | 55 | 47 | 15 |
| S 100/s | 100.00 | 2.353 | 0 | 102 | 91 | 11 |
| S 200/s | 200.00 | 6.325 | 1 | 186 | 310 | 86 |
| S 250/s | 250.00 | 5.189 | 0 | 220 | 297 | 84 |
| S 500/s | 499.98 | 4.940 | 2 | 382 | 746 | 143 |
| S 1000/s | 999.95 | 4.237 | 0 | 601 | 838 | 208 |
| L 1/s | 1.00 | 6.034 | 0 | 3 | 2 | 3 |
| L 10/s | 10.00 | 4.225 | 0 | 24 | 12 | 6 |
| L 50/s | 50.00 | 3.675 | 0 | 102 | 52 | 11 |
| L 100/s | 100.00 | 5.813 | 0 | 190 | 103 | 32 |
| L 200/s | 200.00 | 6.915 | 0 | 337 | 267 | 83 |
| L 250/s | 249.98 | 6.458 | 0 | 402 | 329 | 134 |
| L 500/s | 499.95 | 6.067 | 0 | 688 | 768 | 140 |
| L 1000/s | 999.95 | 4.501 | 0 | 1151 | 918 | 177 |
| S two keys 200/s | 199.98 | 6.514 | 0 | 187 | 143 / 139 | 95 |
| S two keys 500/s | 499.98 | 4.492 | 1 | 384 | 272 / 269 | 143 |
| L two keys 200/s | 200.00 | 7.465 | 0 | 338 | 141 / 142 | 108 |
| L two keys 500/s | 499.95 | 5.515 | 0 | 682 | 310 / 307 | 142 |

CPU is in thousandths of one core over the read window; the whole table
is in the attempt's `summary.md`. At 1,000 large requests a second the
daemon uses 1.15 of the floor device's four cores.

### Pass lines

One session open is 3.491 ms: the handshake cell's 2,418.3 µs plus two
round trips of 0.536 ms.

| Line | Arm | Verdict and reading |
|---|---|---|
| 1 Capacity | S | **PASS**: at 500/s two keys serve 499.98/s, one key 499.98/s; client busy at most 14.3 % |
| 1 Capacity | L | **PASS**: two keys 499.95/s, one key 499.95/s; client busy at most 14.2 % |
| 2 Wait | S | **PASS**: at 250/s the wait's p99 is 2.225 ms, under 3.491 ms |
| 2 Wait | L | **PASS**: 2.276 ms |
| 3 Churn, steady steps | S | **FAIL**: 1 session opened at 200/s, 2 at 500/s and 1 at two keys 500/s; 0 in the other nine steps |
| 3 Churn, steady steps | L | **PASS**: 0 sessions opened in all twelve steps |
| 3 Churn (a) | series | **PASS**: 18 closes at 30.018 to 30.882 s of their own idle, none under 30 s |
| 3 Churn (b) | series | **PASS**: none over 31.003 s; at most one silent past it at once; one session open at each of the 10 checks |
| 3 Churn cost | series | **PASS**: at most 3 sessions opened in a cycle, 0.0097 % of a daemon core against 1 % |
| 4 Failures | S, L, churn | **PASS**: no request other than `ok` in any step or cycle |
| 4 `session_cap` | any | **PASS**: 0 at any rate |
| 5 Resets | bursts | **PASS**: 0 `reset` and 0 `eof` in all 18 bursts of 5, 8 and 16 |

**Line 3's first part fails in arm S, with a driver that held its
schedule.** It says the steady steps open no session beyond the pool's
first fill. Four sessions were opened in read windows, in three of the
arm's twelve steps. What the capture shows of them:

- *The pool had not filled.* The forwarder's rows give the sessions each
  tunnel held. Tunnel 0 held one session through every S step up to
  100/s, warm-ups included: at those rates no request found that session
  in use. The opens are the pool's growth from there, one session at a
  time: its second at 200/s, 19.9 s into the step; its third and fourth at
  500/s, 7 ms apart; and tunnel 1's second in the two-key step at 500/s.
  A request that finds no session parked opens one while the pool is
  under `SESSIONS_PER_CLIENT`, which is the pool's rule
  (`channel/pool.rs`, `lend_session`).
- *Each open sits on one slow exchange.* The requests beside the four
  opens took 15.7, 16.2, 13.4 and 13.5 ms, and they are the only requests
  of their steps' read windows over 10 ms; the steps' 99th percentiles are
  4.5 to 6.3 ms. The driver was at most 4.0 ms behind its schedule in
  those steps. The capture cannot say whether the pool opened a session
  because an exchange was slow, or the exchange was slow because it
  waited for the session to open, nor how those milliseconds divide
  between the tunnel and the daemon.
- *Where nothing opened.* Arm L began with two sessions left from arm S
  and opened two more in the warm-up at 500/s, which is not read. The
  exchanges over 10 ms in L 100/s, L 250/s, L 1000/s, S 1000/s and the
  two-key L step at 200/s met a pool that already held two or more
  sessions.
- *No session was closed and opened again inside a step.* The four closes
  inside steady steps (two at S 250/s, one at L 250/s, one at two keys
  S 200/s) are sessions left from a faster step, closed 30 s into the
  slower one.
- *The cost*, by the line's own third part: two sessions in a 60 s window
  are 0.008 % of a daemon core.

So the first part reads growth on demand as churn: a warm-up at these
rates leaves the pool at one session, and the next session it needs opens
whenever a request first finds that one in use. The verdict is FAIL as
registered. The churn series' three parts, which measure
`EXTRA_SESSION_IDLE` directly, passed.

**Lines 1 and 2.** A second key adds no throughput at 500/s in either
arm, and at 250/s the wait's 99th percentile is under one session open.

### The stranger step

No pass line. The daemon's memory is `VmRSS`; "before" is the second
before the strangers' ramp. The raised pass ran N = 25, 50, 100 and 200
in that order on one daemon, and the default pass 25 and 50 on a fresh
one. "Held" is the driver's count of its open connections, read each
second.

| Cap | N | Held, least | Held, median | RSS before kB | RSS max kB | Growth kB | Descriptors max | Probe ok |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 256 | 25 | 20 | 24 | 279,016 | 280,472 | 1,456 | 59 | 60 of 60 |
| 256 | 50 | 44 | 47 | 280,456 | 281,340 | 884 | 85 | 60 of 60 |
| 256 | 100 | 92 | 97 | 280,892 | 283,068 | 2,176 | 125 | 60 of 60 |
| 256 | 200 | 177 | 192 | 281,828 | 285,384 | 3,556 | 235 | 60 of 60 |
| 25 (default) | 25 | 21 | 24 | 279,532 | 280,512 | 980 | 61 | 60 of 60 |
| 25 (default) | 50 | 45 | 47 | 280,384 | 280,804 | 420 | 61 | 60 of 60 |

- **What the daemon held.** A stranger the daemon closes is dialed again
  at once, as registered, and the driver counted 4,000 to 9,000 redials a
  second in every step (262,981 by the end of the raised N = 25 step,
  442,912 at N = 200, 583,741 at the default cap's N = 50). The silent
  half and the partial quarter cannot account for that, since the daemon
  gives each up to `MESSAGE1_DEADLINE` (4 s); it is the quarter that send
  a whole message 1 of garbage, refused as soon as it is read. So the
  figures below are the cost of N connections open at once with a quarter
  of them turning over at that rate, not of N quiet ones.
- **Memory.** The daemon does not give the memory back between the
  raised pass's steps: its size before each step is higher than before
  the last, and five seconds after the 200 strangers had gone it was
  284,720 kB. So the cost of 200 strangers is read from the first step's
  "before" to the last step's maximum: 6,368 kB, which is 32 kB for each
  stranger. That is an upper reading, because each pass's first "before"
  is a daemon two seconds old. The run starts the pass's daemon and its
  strangers back to back, and the sampler shows that daemon still filling
  (279,016 kB in the second before the ramp, 279,528 kB in the ramp's
  first second); the load series' daemon grew 750 kB in its first two
  minutes on one request a second. So a first step's growth, 1,456 kB
  under the raised cap and 980 kB under the default, is the daemon's own
  start and its 25 strangers together, and the run does not separate
  them. Read from baselines that had settled, the later steps give
  18 to 22 kB each (884 kB for 50, 2,176 kB for 100, 3,556 kB for 200),
  and N = 25 to N = 200 together give 4,928 kB. The cost of a held
  stranger is between 18 and 32 kB. The daemon's resident size is about
  280 MB throughout.
- **Descriptors.** The daemon holds 36 with no stranger. The most it held
  was 235 at N = 200, which is 36 and 199: all but one of the 200 were
  open at the daemon in one sample. One descriptor for each connection
  the daemon has accepted is the bound.
- **The shipped cap.** At the default 25 the daemon's descriptors stop at
  61, which is 36 and 25, with 25 strangers dialing and with 50.
- **What the probe shows.** The enrolled client held its session before
  the strangers came and was answered every second, 60 of 60, at every N
  under both caps. Its slowest answer was 48 ms, at N = 200; at every
  other N the slowest was 11 ms or less. The step does not show a new
  enrolled client connecting while strangers fill the cap: the probe
  rides the session the tunnel already holds.

### Beyond the lines

- **What a request pays when the pool grows.** The four exchanges beside
  the read windows' opens took 13.4 to 16.2 ms. Line 2 takes one session
  open as 3.491 ms, the handshake's daemon time and two round trips. If
  those exchanges are the ones that waited for the new session, a session
  opened under load costs its request about four times that figure. The
  run was not built to separate the two readings.
- **A client holds up to `SESSIONS_PER_CLIENT` sessions at ordinary
  rates.** One tunnel held four sessions from 500 small requests a second
  up, and two at 200. A count of connections for each enrolled client
  starts from four, not one.

### What follows

- **`SESSIONS_PER_CLIENT` and `EXTRA_SESSION_IDLE` stand.** Line 1 found
  no throughput the pool's cap withheld, line 2 found no wait as long as
  a session open, and the churn series, which measures the idle directly,
  passed.
- **Line 3's first part failed as registered, and that verdict stays.**
  It asked that the steady steps open nothing after the pool's first
  fill. The pool does not fill once: a lend that finds no parked session
  dials one while its key is under the cap, at any time. The four opens
  were that growth. None followed a session closed for idle in the same
  step, which is the one thing `EXTRA_SESSION_IDLE` could cause and the
  thing the line was written to catch.
- **How a later run reads the line (2026-12-24).** A run registered
  after this one counts, in each steady step's read window, the sessions
  opened after a session on the same tunnel closed in that window, and
  passes on none. Sessions opened on demand are reported beside it and
  fail nothing. `scripts/bench/rt_p10_summary.py` reads the line as this
  run registered it; the run that registers the new reading changes the
  script and its test with the registration.
- **`rpc-connections-max` keeps its default, now `default_connection_cap`**
  (`RT-O9.4`, `INPUT_GRAMMAR.md` IG-Q12; `RPC_CHANNEL.md` §6.3). This
  step's input to that ruling is one descriptor and 18 to 32 kB for a
  held connection, counted at 32 kB. Neither binds on the floor device.
  How many clients the default serves is the Assumption named there, not
  a finding of this run.

## The first two attempts, and the driver's fault (2026-12-24)

**Two attempts at the load series were made at `531dbe7b40` and are set
aside.** Attempt 1 ran 05:27Z to 06:38Z, with another lane's test run on
the client host by mistake; attempt 2 ran 07:44Z to 08:56Z on a quiet
client host. Their captures are `attempt1/`, `attempt2/` and `dry/`, with
the conditions and step logs beside them.

**Neither was a steady load.** The
load driver wrote each request's row to its file from a thread of the
runtime it runs its timers and sockets on. A write to the disk stops that
thread for as long as the disk takes, and the schedule waits with it; the
requests then owed go out together. In every step from 50 requests a
second up, in both attempts, the driver called `connect` for some
requests more than 20 ms after their scheduled time, the most 300 ms at a
one-key step and one second at a two-key step. The steps at 20 a second
and below were never more than 5.1 ms late.

Shown on the client host against a stub that answers at once
([`driver_schedule/summary.md`](rt_p10_tunnel_pool_load_20261224_captures/driver_schedule/summary.md)):
at 100 requests a second the driver was up to 122 ms late in each of four
trials with its rows on the disk, and never more than 4.1 ms late in four
trials with its rows in memory.

Those attempts counted sessions opened at 50 and 100 requests a second,
each after a late batch, and a few requests that waited one second in
`connect`, each in a batch the tunnel's listen queue did not take whole.
The run read above has neither. The lines that passed in those attempts
were read from the same load and are not a result either: the load series
of both is set aside, with the stranger step that ran on the same driver.
The handshake cell does not use the driver and stands.

**Amended 2026-12-24, after those attempts were read and before the run
read above.** What changed:
- *The instrument.* A row is queued to a thread that does nothing but
  write rows; the driver and the forwarder, which is the same program,
  both use it. With it the driver's most was 4.8 ms behind its schedule
  over 342,000 requests at 50 to 1,000 a second, rows on the disk.
- *A gate.* A one-key or two-key step at or below 500 requests a second
  is void if the driver called `connect` for any request of its read
  window more than 20 ms after its scheduled time. The summary checks it,
  and read by the amended summary both attempts are void at every
  such step from 50 a second up.
- *The subject* is the commit carrying this amendment. The handshake cell
  is not run again: no file its harness builds has changed, and one
  session open is read from its 2,418.3 µs.
- *The run.* A dry run, then at most two registered attempts, on the same
  floor device and client host, under the lines, statistics, gates and
  layout registered above, unchanged but for the gate.
