# `RT-P10`: the tunnel's pool under load, against the floor device. Registration of 2026-12-11

**State of this record: registered; nothing has run.** Results are added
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

**Subject.** `shekyl-rpc-tunnel` and `shekyld` at the commit carrying this
registration, which includes #1800 (the tunnel takes a place before it
accepts). Both are built with `cargo build --release` under the pinned
toolchain (1.97.1), from a fresh clone of that commit.
- The daemon runs on the floor device, unpinned: regtest, Tor off, its own
  data directory, and the channel listener on the Foundation LAN.
  `rpc-connections-max` is the default 25, except in the stranger step's
  raised pass.
- The tunnels and the driver run on the **client host**, a build VM on the
  Foundation LAN with 16 vCPUs, which no other lane claims during the run.

**The chain.** Before the series, the daemon is started once with the
armed lever (`--dev-rpc`) and a throwaway regtest `mine-address`. The
driver's `generate` command then mines 200 blocks through this
computer's owner leg (`dev_block_generate`), and the daemon is stopped.
Every measured start is on that data directory without `--dev-rpc` and
without a mining address, so the daemon under load runs no lever and no
miner. Arm L reads those blocks.

**The instrument.** `rust/shekyl-rpc-tunnel/examples/rt_p10_tunnel_load.rs`,
a dev-only example with no production code beside it. Besides
`generate`, it has four commands:
- **`forward`** sits between one tunnel and the daemon: a TCP forwarder on
  the client host's loopback, configured as that tunnel's daemon address.
  Each connection it accepts is one session opened, and so one daemon
  handshake. It writes one row per connection with the opened and closed
  times, so a session opened between two samples is still counted. A
  forwarder serves one tunnel, so the two-key arm's opens are counted per
  key. The hop adds a loopback copy each way; both arms carry it.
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
  - `reset`: the connection was reset;
  - `eof`: it was closed before a whole answer;
  - `timeout`: the consumer's timeout ran out;
  - `connect_failed`.

  A request that does not end `ok` is never retried. With two tunnels,
  arrivals alternate between them.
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
  its latency.

**The floor device's sampler** is a shell loop that does no other work. It
reads `shekyld` each second:
- CPU from `/proc/<pid>/stat`, utime + stime;
- resident memory from `/proc/<pid>/status`, `VmRSS`;
- open descriptors as the entries of `/proc/<pid>/fd`, read through
  `sudo`. The hardened daemon is not dumpable, so its own account cannot
  list that directory. A second where the count cannot be read is
  recorded as unread, never as zero, and voids the step.

**The client host's sampler** reads, each second, the host's busy share
from `/proc/stat` and each tunnel's CPU from its `/proc/<pid>/stat`.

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
served when it ends `ok` within its step. The series stops two steps past
the knee. Each arm then runs one more step at **half the knee rate**,
rounded down to a whole rate, for pass line 2. If no step reaches the
knee, there is no knee, and that is reported; the half-knee step and the
two-key arm then run at 500 requests per second.

**The two-key arm.** The knee step and the step below it are repeated
with two enrolled keys, two tunnels and two forwarders, giving the daemon
8 sessions. Arrivals alternate between the tunnels.

**The churn series.** Arm S, at half the knee rate. A first 30 s burst
fills the pool and is not read. Each cycle is then an idle gap followed
by a 30 s burst, and the burst's opens are that gap's reopens. The gaps
are 10, 20, 29, 31, 45 and 60 s, three cycles of each, in that order.

**The burst step** (Rick, 2026-12-11). On one tunnel, bursts of 5, 8 and
16 connections opened at once, three of each. One set runs on a pool idle
for 60 s and one on a warm pool, during arm S at the step below the knee.

**The stranger step** (Rick, 2026-12-10). N = 25, 50, 100 and 200, each
held for 60 s after a 10 s ramp, with an enrolled probe each second.
- **Raised pass:** the daemon runs with `--rpc-connections-max 256`, so
  that every N is held and its cost is measured.
- **Default pass:** N = 25 and N = 50 again at the default 25. This shows
  what the shipped cap does to the enrolled probe.

**On the same claim, first: `handshake_daemon_cpu_ns` at the pinned
compiler** (ruled 2026-12-10). The ledger row is stale only because the
toolchain moved to rustc 1.97.1 (`71b51abfaa`). Its capture is
`rt_p6_mac1_stranger_20261020`, at `5db6eeda8f`, built with 1.94.0.
- **Subject.** `shekyl-rpc-channel`'s handshake at the commit carrying
  this registration, built in release on the floor device from the same
  clone.
- **Instrument, counts, statistics, gates and conditions** are those of
  `rt_p6_mac1_stranger_20261020.md`, unchanged:
  - the instrument is `examples/rt_p6_handshake_cost.rs`, with honest,
    `tag_flipped` and `no_bundle` message 1s;
  - 200 warm-ups, then 10,000 of each;
  - the summary is `scripts/bench/rt_p6_summary.py --mac1`;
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
     first fill: the forwarder counts nothing new.
   - In the churn series, gaps shorter than 30 s reopen nothing.
   - In each gap-and-burst cycle, the reopen cost is at most 1 % of one
     daemon core. The cost is the sessions opened in the cycle's burst
     times the handshake cell's daemon 99th percentile, over the cycle's
     length (the gap plus 30 s).
4. **Failures.**
   - No request ends other than `ok` at or below the knee.
   - Above the knee, every outcome is counted by class and never retried.
     `pool_full` and `session_cap` are counted separately.
   - **Any `session_cap` at any rate fails the run.**
5. **Resets** (Rick, 2026-12-11). Every burst of 5 or more concurrent
   connections shows zero `reset` and zero `eof`.

The stranger step has no pass line. It records memory, descriptors and
the enrolled probe at each N, and the memory share is ruled from those
results (Rick, 2026-12-10).

**Statistics.** Nearest-rank median, 90th and 99th percentiles and maximum
of each interval, by `scripts/bench/rt_p10_summary.py`. The script refuses
a capture of any other shape, checks the gates, and reads each pass line.
It reports a void run as VOID and reads no line from it.

**Gates.** A step is void if:
- at 1 request per second, fewer than all of its requests end `ok`;
- any sampler second is unread;
- the floor device's under-voltage alarm is raised during it; or
- the forwarder saw no connection where a request ended `ok`, which shows
  the tunnel did not go through it.

A void step is run again once. Two void runs of the same step void the
attempt.

**Conditions recorded at the start and the end:** the floor device's
load, temperature, governor and under-voltage alarm, and whether its
testnet daemon is active; the client host's load; and the LAN round trip
read by the forwarders.

**The capture's layout.** One directory per attempt, which the summary
reads and refuses in any other shape:
- `S/<rate>.tsv` and `L/<rate>.tsv`: the one-key steps' request rows,
  the half-knee step among them;
- `S2/<rate>.tsv` and `L2/<rate>.tsv`: the two-key arm's;
- `churn/gap<g>_<k>.tsv`, `burst/<idle|warm>_<n>_<k>.tsv` and
  `strangers/<raised|default>_<n>.tsv`;
- `forward_0.tsv` and `forward_1.tsv`: the two forwarders' rows for the
  whole series;
- `floor.tsv`: the floor device's sampler, each second the epoch time,
  CPU ticks, `VmRSS` in kB, descriptors or `unread`, and
  `vcgencmd get_throttled`;
- `client.tsv`: the client host's sampler, each second the epoch time
  and the busy share in thousandths;
- `clk_tck`: the floor device's clock ticks per second;
- `handshake_p99_ns`: the handshake cell's daemon 99th percentile.

A forwarder's failed upstream connect makes the capture refused.

**Captures:** `docs/benchmarks/rt_p10_tunnel_pool_load_<date>_captures/`.
They hold that directory, the summary, the conditions, the script that
drove the series, and `SHA256SUMS`.

Addresses are recorded as their roles ("the floor device", "the client
host").

**What this does not measure.**
- An onion leg: the tunnel's daemon is reached over the LAN only.
- A consumer that keeps HTTP connections alive.
- The daemon's work on a block that carries transactions.
- Another lane's load on the daemon.

**Dry run, then the registered run.** The dry run is arm S at 1 and
2 requests per second for 15 s each, one burst of 5, and the stranger step
at N = 25 for 15 s. It runs through the same commands and the same
summary, and is recorded here. The registered run follows under the
claim, with fresh output directories and a fresh daemon data directory.
At most two registered attempts are made. A void attempt is recorded with
its cause, the cause is fixed, and the second runs under the same lines.
