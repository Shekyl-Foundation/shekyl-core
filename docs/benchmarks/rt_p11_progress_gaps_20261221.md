# `RT-P11`: how long a healthy onion leg delivers nothing. Registration of 2026-12-21

**State of this record: registered 2026-12-21; the dry run done
2026-12-23; both registered attempts void by the registered gate (the
first's node role never started; in the second, two of sixteen gaps
samples lost their circuits). Nothing is derived. The maintainer accepted
attempt 2 and kept `PROGRESS_MISSED` at 90 seconds, with no third attempt
(2026-12-23).** Results are added
under "Results"; "Registered before the run" is not edited afterwards. An
amendment made before any registered result is read is dated and says
what changed.

## The question

A node sends a progress record every `PROGRESS_INTERVAL` (30 seconds)
while it owes a caller an answer, and a caller that hears nothing for
`PROGRESS_MISSED` ends its session as silent
([`RPC_CHANNEL.md`](../design/RPC_CHANNEL.md) §10, `RT-O38`). The 90
seconds `PROGRESS_MISSED` carries is an Assumption. If a healthy onion leg
can hold records back for longer than that, the limit cuts live calls.

The maintainer ruled on 2026-12-21 that this probe is run before the
slice lands (`RT-W16`), and that `PROGRESS_MISSED` is set from it by the
rule in "The derivation" below, which §10 fixed before any run.

The probe measures the limit's own subject: the gap a caller sees between
one arrival and the next, through Tor, to a node on the floor device.

## Registered before the run

**Subject.** `shekyl-rpc-stream` at the commit carrying this registration
(the progress record sealed by `RecordStream::begin_progress`, pull
request #1973). The harness is
`rust/shekyl-rpc-stream/examples/rt_p11_progress_gaps.rs`, built in
release with the pinned toolchain (1.97.1): on the floor device from a
fresh clone of that commit, and for the client hosts on a build VM from
the same commit.

**What runs.** One TCP connection per sample. On it:
- the real `hybridXK` handshake, as `RT-P9` ran it;
- a real record stream on each side;
- the client sends one request of a stated length, and stamps the instant
  the flush that carries its last record completes ("sent");
- the node role reads the whole request and stamps its last byte. That
  instant is where its intervals start, as the node's do;
- at each whole `PROGRESS_INTERVAL` after it, while that is short of the
  sample's hold, the node role seals one progress record with
  `begin_progress` and flushes it. This is the sealing the daemon's
  listener calls. The timer around it is the harness's own;
- at the hold, the node role sends a short answer that carries the count
  of progress records it sealed, and closes;
- the client stamps every read of its transport that returns bytes, with
  the byte count, below the record stream. A progress record is 529 bytes
  on the wire, and it has arrived at the read that brings its last byte.

The node role is a process of the harness, not `shekyld`. No call a real
node serves can be held open for a chosen time, and what is measured is
the leg and the sealing, which are the same.

The client's own silence limit is set past the sample's hold, so the
probe never ends a wait it is there to time.

**The leg.** Each client reaches the node role through a Tor client on
its own host (a `tor` process of its own, with a SOCKS port only). The
node role is behind a temporary onion service published by a separate
`tor` process on the floor device, with its own data directory and no
SOCKS port. Each connection uses a fresh SOCKS username, so Tor puts it on
a circuit of its own. The Tor version on each host is recorded.

**The hosts.** The floor device is a Pi 4 of the class
[`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc)
names, with nothing else running on it. The clients are four hosts: a
build VM on the Foundation's uplink, and three hosts on other continents.
All four run at once.

**The arms:**
- **Gaps.** On each client host, four samples one after another, each an
  ordinary request of 4,096 bytes held for 3,480 seconds. That is
  `SHARD_SHOW_WAIT`, the longest limit a method has, so each sample is
  the longest call a caller can make: 115 progress records and then the
  answer. Sixteen samples on sixteen circuits, about 1,840 records, over
  about four hours.
- **First silence, a submission.** On each client host, 30 samples of a
  submission of 262,132 bytes (`SUBMISSION_CAP`), held 60 seconds: one
  progress record, then the answer.
- **First silence, the largest ordinary request.** On each client host,
  30 samples of an ordinary request of 335,072 bytes, held 60 seconds.
  That is the largest request a client's code can build that is not a
  submission: one page of `chain_spent` at `MAX_SPENT_KEY_IMAGES` (5,000)
  key images. The largest a shipped path builds today is smaller, about
  229 KB, when a wallet checks a reserve proof at its cap.

The first-silence arms run after the gaps arm, on the same build and the
same onion service.

**What is stamped.** Times are nanoseconds on the Unix epoch, read once at
the start of each process and carried on a monotonic clock after it.
- **The client:** connected, sent, every read with its byte count, and
  answered (with the node's count of records sealed) or the error that
  ended the sample.
- **The node role:** for each progress record, the instant its flush
  completed and the process's CPU time (user and system ticks) then. A
  record that could not be sealed is a row that says so.

**What is derived**, by `scripts/bench/rt_p11_summary.py`, for each arm:
- **the first silence** of a sample: from "sent" to the arrival of its
  first progress record;
- **each later gap:** from one progress record's arrival to the next;
- the count, minimum, nearest-rank median and 99th percentile, and
  maximum of each;
- how many reads completed two records at once;
- **the node's CPU for sending:** ticks between its first and last
  progress record, over the records sent.

A sample that ends without its answer is recorded with the reason. Its
last wait is not a gap: a gap has an arrival at each end. The time it
waited before it ended is reported beside the gaps.

**Gates.** An attempt is void if, in any arm, fewer than 90 % of the
samples are answered, or if an answered sample's count of arrivals differs
from the count the node role says it sealed. A void attempt derives
nothing.

**Conditions recorded at the start and the end:** the floor device's load,
temperature, governor and under-voltage alarm; each client host's load;
the time of day.

**The derivation.** Fixed in `RPC_CHANNEL.md` §10 before this
registration, and restated here unchanged:

> `PROGRESS_MISSED` is the longer of the longest first silence and the
> longest later gap, plus one `PROGRESS_INTERVAL` as margin.

Over every answered sample of every arm and every client host, rounded up
to the next whole second. The figure the rule gives replaces the 90
seconds, whether it is above or below it, and lands with a
measurement-ledger row measured by `BA-T53` on this capture.
`PROGRESS_INTERVAL` is not derived here and stays 30 seconds.

**Captures:**
`docs/benchmarks/rt_p11_progress_gaps_20261221_captures/`: the node role's
TSV, each client host's TSVs for each arm, the summary, the conditions and
`SHA256SUMS`. The onion address is not recorded: it is a throwaway key.
Hosts are named by role.

**What this does not measure.**
- A node under load from other callers, or one whose runtime is busy with
  its own work when a record is due. The harness's node role does nothing
  else.
- The daemon's own timer for the record (`OneMessage::poll_progress`),
  which the daemon's tests cover with a paused clock.
- A caller on a slow or lossy last mile. The four client hosts are
  servers.
- More than one day's Tor weather.

**Dry run, then the registered run.** The dry run is one sample of each
arm from each client host with a hold of 100 seconds, after the onion
service's descriptor is published, through the same commands and the same
summary, recorded here. The registered run follows under the claim, with
fresh output directories and a fresh node identity. At most two registered
attempts; a void attempt is recorded with its cause, the cause is fixed,
and the second is made under the same lines.

## Results

### The hosts and the build

- The commit: `c722688ae76659b04e012de1525f1e2768c64b63`, the head of
  pull request #1973 that day, which carries this registration and the
  harness unchanged.
- The floor device: a Raspberry Pi 4 Model B Rev 1.4 with 8 GB, set up for
  this probe (rustc 1.97.1 by rustup, `tor` 0.4.8.10 from the
  distribution with its default service disabled). It runs Ubuntu 24.04.5
  (kernel 6.8.0-1068-raspi), not the release of the first floor Pi; the
  maintainer ruled on 2026-12-23 that every Pi 4 in the fleet is a floor
  device. Nothing else ran on it. The harness was built there
  in release from a fresh clone of the commit (7 min 22 s); the binary's
  SHA-256 is `f281826cda3020160793f38861bb15f474f23a047a9fada448fb92b8171f349d`.
- The clients: a build VM on the Foundation's uplink, and three hosts in
  Asia, Oceania and South America. The x86_64 binary was built in release
  on the build VM from the same commit; SHA-256
  `e023bc3366398b337b7813b6f19a735296603f58fa4399862fffad72f4c5675e`.
  Each ran `tor` 0.4.9.18 of its own with a loopback SOCKS port only.
- The onion service: one `tor` on the floor device with its own data
  directory and no SOCKS port, the same for the dry run and both
  attempts.

### The summary, corrected before the run

The summary grouped samples by the kind of request. The gaps arm and the
largest-request arm both send an ordinary request, so the two were one
group, and the 90 % gate would have counted them together. It now takes a
client directory's name as its arm (`gaps`, `submission`, `largest`) and
applies the gate arm by arm over every leg, as registered. On the dry
run's rows with one gaps answer removed it reports 3 of 4 answered and
voids the attempt.

### The dry run, 2026-12-23 02:52Z to 02:59Z

One sample of each arm from each client, held 100 seconds. All twelve
answered, each with three progress records and the answer; the node role
sealed 36 records. First silences 30.5 s to 33.1 s; later gaps 29.87 s to
30.10 s; no read completed two records. The floor device's temperature
was 72.1 °C at the start and 64.3 °C at the end (it had just built the
harness), with no throttling flag. The rule on these rows gives 64 s; a
dry run derives nothing.

### Attempt 1, 2026-12-23 03:00Z: void

The dry run's node role was still running and held the port, so the
attempt's node role, with its fresh identity, failed to bind and exited.
The clients reached the old node role, which refused their handshake:
every gaps sample on every leg ended "message 2: early eof", and the
clients were stopped within a minute. Nothing is derived from it; its
files are kept with the captures.

The cause is fixed: the floor device's script now refuses to start a node
role while one runs or the port is held, and checks that the new one is
listening before any client starts.

### Attempt 2, 2026-12-23 03:01:47Z to 08:01Z: void

The gaps arm answered 14 of its 16 samples, under the 90 % the gate
requires, so the attempt is void and nothing is derived from it. The
first-silence arms answered 120 of 120 (the largest ordinary request) and
119 of 120 (the submission).

Three samples ended without their answer, each the same way: the
connection closed in the middle of a record ("the record is short of its
length"):
- the gaps arm's second sample from Asia: records every 30 s until
  04:08:51Z, then nothing, and the close 36.8 s after the last record;
- the gaps arm's second sample from Oceania: records until 04:08:55Z,
  then nothing, and the close 136.4 s after the last record;
- the submission arm's twenty-third sample from the build VM: its one
  record at 07:18:02Z, then no answer, and the close 120.9 s later.

For the first two, the node role's next writes failed with "broken pipe"
(record 20 at 04:09:51Z, record 24 at 04:11:55Z): the circuits were gone,
both within a minute of 04:09Z, while the build VM's and South America's
samples of that hour ran on. The onion service's `tor` logged nothing
then. What failed was the leg, not the pace of the records on a live one.

The floor device's conditions: 63.3 °C, load 0.27, governor `ondemand`,
no throttling flag at the start; 60.9 °C, load 0.00, the same at the end.
The node role sealed 1,892 progress records at 847 clock ticks of process
CPU, 0.45 ticks a record.

The summary's full output and every host's rows are with the captures.

### The maintainer's ruling, 2026-12-23

The registered gate's verdict stands as above: attempt 2 is void, and the
rule derives nothing from it. The maintainer accepted the run anyway and
kept `PROGRESS_MISSED` at 90 seconds, with no third attempt (Rick,
2026-12-23), waiving the condition of 2026-12-21 that this probe sets
the figure before the slice lands.

What the answered samples show, read for the ruling and not derived by
the rule: the longest silence on any answered sample was 47.673 s, a first
silence (a submission, from Asia); the longest later gap was 33.026 s.
The rule would have given ceil(47.673 s) + 30 s = 78 s. So 90 seconds is
the ruling, not the rule's output, and it is 42 s above the longest
silence an answered sample met. No measurement-ledger row lands: the
figure is not a measured one.

The third lost sample (the submission from the build VM, closed 120.9 s
after its one record) has no established cause.

For later probes (Rick, 2026-12-23): each arm takes enough samples that a
few lost circuits cannot void it. Sixteen samples at a 90 % gate allowed
one.
