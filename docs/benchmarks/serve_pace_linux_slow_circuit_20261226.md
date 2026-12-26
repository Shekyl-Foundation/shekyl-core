# The Linux holder's slow fetches and the slow circuit (BA-T61). Run of 2026-12-26

**State of this record: run 2026-12-26, 18:18Z to 21:38Z, every
counted arm stood.** It is item 1 of the requester-progress round's
pre-flight ([`REQUESTER_PROGRESS.md`](../design/REQUESTER_PROGRESS.md)
§8), read with BA-T60
([`serve_pace_windows_20261226.md`](serve_pace_windows_20261226.md)) for
`RQP-Q3` (Rick, 2026-12-26). It was registered before it ran, as BA-T61
in [`BENCHMARK_ALIGNMENT.md`](../design/BENCHMARK_ALIGNMENT.md), and the
registration was amended before any slow-circuit arm each time a shaper
failed its check.

## What was asked

Rick, 2026-12-26: run the Linux holder with BA-T60's probe and paces;
add a slow-circuit arm on both holders, the reader unthrottled and the
requester's network link limited to about 5, 10 and 20 KB/s, at least
10 fetches each; record both totals and what the requester saw. The
question the gate for `RQP-Q3` answers: does the stall rule cut an
honest requester on a slow circuit, or only a reader that will not read?

## Method

- **The probe.** `shekyl-p-loopback`'s ignored tests
  `serve_pace_holder` and `serve_pace_requester` (BA-T60's Method has
  what each runs). The requester was built at shekyl-core #2095
  `747704070c`, the probe as #2087 merges it: its relay waits one step
  after each response write, ten steps a second, and banks no silence,
  and `longest_gap` starts at the first response byte. The Linux holder
  was built at `fb28fb5603`; its code is that build's but for one
  import path, the full shard now coming from the probe's own module
  with the same bytes.
- **Three parts.**
  - **(a) The Linux holder at BA-T60's paces**: unthrottled, 70,000,
    20,000, 10,000 and 5,000 bytes a second, 12 fetches an arm, three
    at a time, through one unshaped requester Tor.
  - **(b) The slow circuit, on each holder.** The reader unthrottled
    (`SERVE_PACE_RATE=none`). The requester ran in three network
    namespaces of its own for each holder, each with its own pinned
    Tor, one fetch at a time in each, so three fetches ran at once and
    the two holders' arms never shared a link. Each namespace's link
    was a veth pair routed out through the requester's host, limited on
    both ends' egress to the arm's rate: a token bucket, burst 3,000
    bytes, with a 10,000,000-byte queue that drops nothing. Arms: an
    unshaped control, then 20,000, 10,000 and 5,000 bytes a second, 12
    fetches each (four in each namespace).
  - **(c) The Windows holder again at BA-T60's paces, on the step
    relay**, through a fourth unshaped requester Tor of its own, so
    that (a) compares Linux with Windows on one reader.
- **The shaper's check.** Before any slow arm, each shaped link moved a
  3,000,000-byte plain transfer from its host side at its rate within
  10 % with no gap of 5 s. Three shapers failed it first, and each was
  replaced, with the registration amended, before any arm ran on it
  (BA-T61's row has their figures). The fourth passed on all six links
  with nothing dropped: about 19,130 bytes a second at 20,000, longest
  gap 0.26 s; about 9,540 at 10,000, 0.77 s; about 4,772 at 5,000,
  1.51 s.
- **The holds, read at the requester's Tor.** Each requester Tor
  recorded the XOFF and XON it sent, as control-port `STREAM` events,
  and its edge info log recorded the bytes it held at each XOFF. The
  holder's Tor is production's launch, which logs at notice and has no
  control port; the requester's Tor sends both cells, so a fetch's holds
  are read there.
- **Totals.** Each holder was one process for its whole run. Its nine
  totals were read before each arm and at least 35 s after the arm's
  last fetch ended, and every move of a total was logged with its time.
- **Classes, as registered.** A fetch is **whole** (the client verified
  the shard), **cut at the holder** (`stall_cuts` or
  `whole_response_cuts` moved for it), **ended by the requester's own
  bound** (the client's 30 s without a byte or 600 s in all, with
  neither total moving for it) or **not reached** (the dial or the head
  failed; run again, not counted). An arm stands when at least ten of
  its fetches are counted. A fifth outcome came up that the registration
  did not name: the requester's Tor closed the stream because the
  circuit was destroyed (`REASON=DESTROY`), with no total moving. This
  record calls it **ended in transit** and gives each arm's count both
  with it counted and without; every arm stands either way.
- **Joining cuts to fetches.** The endpoint keeps no per-request record
  of a cut (invariant 5); the per-arm totals need no join, and the join
  is this record's. Each move of a total is matched to one non-whole
  fetch, the matching as large as it can be. A move lies in its fetch's
  span: no sooner than the rule's own time after the holder accepted
  (30 s for a stall, 600 s for the whole response, less 2 s for the
  clocks), and before the requester's Tor saw the holder's side end the
  stream (`REMOTE_REASON=DONE`, plus 2 s), or within 15 s of the
  requester's own end where the requester ended it. Fetches the holder's
  side ended early are matched first, since each owes a cut. The join
  was first made the BA-T60 way, a cut going to the earliest-started
  overlapping fetch; that put cuts on fetches whose streams were still
  moving while fetches the holder had ended went without one, so it was
  replaced, after the rows were seen. Both outputs are in the captures.
  In every arm the joined stall and whole-response cuts equal the
  holder's own before-and-after differences, as any full matching must.
  **The join is not unique.** Of the 61 moves, 18 lie in one fetch's
  span only; the others lie in two or three, mostly fetches that
  started together (`join_ambiguity.txt`). So this record gives per-arm
  counts, which need no join, and figures that hold for any attribution:
  when the requester's Tor saw the holder's side end a stream early, and
  whether every cut can be given its own fetch with an XOFF before it.
  The matching's per-fetch times are in the captures only.
- **One diagnostic fetch, not counted.** After part (b) on the Linux
  holder, one more fetch at 5,000 bytes a second with the holder's
  sockets sampled twice a second (`ss`: send and receive queues, socket
  memory, the sender's zero-window backoff). Its cut is in the holder's
  totals after the last arm's read and is in no arm.

## Environment

- **Linux holder.** A build VM: Debian 13, Linux 6.12, 16 processors,
  31 GB.
- **Windows holder.** BA-T60's: the estate's Windows host, its testnet
  node running and untouched throughout.
- **Requester.** A second build VM: Debian 13, Linux 6.12, 16
  processors.
- **Tor.** Every Tor was the pinned tor 0.4.9.18 (Expert Bundle 16.0.4
  on Windows), checked against `config/tor_pins.json`.
- **Clocks.** Offsets were measured against one reference before the
  run: the holder's clock minus the requester's was 11 ms for the Linux
  holder and 860 ms for the Windows holder (±1.0 s, half the round
  trip). The join moves the holder's times by these.

## Results

### (a) The Linux holder at BA-T60's paces

| Pace (bytes a second) | Fetches | Whole | Cut at the holder (`stall_cuts`) | Requester's bound | BA-T60, Windows: whole / cut |
|---|---|---|---|---|---|
| unthrottled (control) | 12 | 12 | 0 | 0 | 12 / 0 |
| 70,000 | 12 | 12 | 0 | 0 | 12 / 0 |
| 20,000 | 12 | 10 | 2 | 0 | 10 / 2 |
| 10,000 | 12 | 5 | 7 | 0 | 5 / 7 |
| 5,000 | 12 | 0 | 8 | 4 | 2 / 10 |

- **The holder's totals reconcile.** In each arm `served` and
  `stall_cuts` moved by 12 between them, `whole_response_cuts` stayed at
  zero, and nothing else moved.
- **At 5,000 no fetch can be whole on the step relay.** The four the
  holder served ended at the client's 600 s bound, 602.0 to 602.6 s in,
  with 2,897,440 to 2,950,724 bytes read: a 3,002,957-byte response
  takes 600.6 s at that pace. BA-T60's two whole fetches at 5,000 came
  on its cumulative relay, which spent the dial's silence later.
- **The cuts.** The requester's Tor saw the holder's side end every cut
  stream early: by 49.5 to 56.1 s into the fetch at 20,000, 79.3 to
  125.7 s at 10,000 and 73.4 to 188.0 s at 5,000; the holder's cut came
  before that. The requester went on reading what Tor held and saw the
  end later: at 146 to 156 s at 20,000, 290 to 319 s at 10,000 and 553
  to 583 s at 5,000, having received 2,660,770 to 2,978,018 bytes.
- **Every cut fits an XOFF about 30 s before it.** Every paced fetch at 70,000 and
  below had XOFFs from the requester's Tor; the control had none. Each
  XOFF came when that Tor held 244,000 bytes or more of the stream that
  the reader had not taken (its info log: `total-buffered` 244,388 and
  up against `xoff-limit=244000`). The 17 cuts can each be given a fetch
  of its own on which an XOFF began 27 to 31 s before the cut; that
  holds whichever of the fetches that could take a cut is chosen where
  it matters, and the counts do not depend on it.
- **On one reader, Linux and Windows match.** At 20,000 and 10,000 the
  Linux holder's whole and cut counts are BA-T60's Windows counts
  exactly; part (c) repeats the Windows holder on this run's relay
  below.

### (c) The Windows holder at BA-T60's paces, on the step relay

| Pace (bytes a second) | Fetches | Whole | Cut at the holder (`stall_cuts`) | Requester's bound | Linux, part (a): whole / cut |
|---|---|---|---|---|---|
| unthrottled (control) | 12 | 12 | 0 | 0 | 12 / 0 |
| 70,000 | 12 | 12 | 0 | 0 | 12 / 0 |
| 20,000 | 12 | 10 | 2 | 0 | 10 / 2 |
| 10,000 | 12 | 6 | 6 | 0 | 5 / 7 |
| 5,000 | 12 | 0 | 10 | 2 | 0 / 8 |

- **The holder's totals reconcile**, as in (a), and the joined cuts
  equal them in every arm.
- **Windows and Linux match on one reader** within a fetch an arm:
  whole 12, 12, 10, 6 and 0 of 12 against Linux's 12, 12, 10, 5 and 0.
  At 5,000 the two fetches not cut were the holder's `served`, ended at
  the client's 600 s bound, as on Linux.
- **The cuts.** The requester's Tor saw the holder's side end the cut
  streams whose body came short by 52.8 s at 20,000, 108.7 to 125.9 s
  at 10,000 and 194.6 to 224.2 s at 5,000. The requester saw the end at
  159 to 170 s at 20,000, 299 to 319 s at 10,000 and 575 to 604 s at
  5,000, having received 2,661,410 to 3,001,601 bytes.
- **The XOFFs.** Every paced fetch at 20,000 and below had XOFFs, and 11
  of 12 at 70,000. As on Linux, the 18 cuts can each be given a fetch of
  its own on which an XOFF began 27 to 31 s before the cut.

### (b) The slow circuit

The reader took every byte as it came. No requester Tor in any
slow-circuit arm sent an XOFF or an XON, on either holder: their edge
logs and control-port records hold none.

| Link (bytes a second) | Holder | Fetches counted | Whole | Cut at the holder: stall / whole response | Requester's bound | Ended in transit |
|---|---|---|---|---|---|---|
| unshaped (control) | Linux | 12 | 12 | 0 / 0 | 0 | 0 |
| 20,000 | Linux | 12 | 12 | 0 / 0 | 0 | 0 |
| 10,000 | Linux | 12 | 12 | 0 / 0 | 0 | 0 |
| 5,000 | Linux | 12 | 0 | 10 / 1 | 0 | 1 |
| unshaped (control) | Windows | 12 | 12 | 0 / 0 | 0 | 0 |
| 20,000 | Windows | 12 | 11 | 0 / 0 | 1 | 0 |
| 10,000 | Windows | 12 | 7 | 3 / 0 | 0 | 2 |
| 5,000 | Windows | 12 | 0 | 9 / 2 | 0 | 1 |

- **The holders' totals reconcile.** In each arm the joined cuts equal
  the holder's own differences, and nothing but `served` and the two
  cut totals moved. On the Windows holder at 20,000 `served` moved by
  11: the twelfth fetch was the one the requester's bound ended, which
  the holder neither served nor cut. Windows at 5,000 had two fetches
  not reached (dial timeouts in one namespace), run again there.
- **Without the in-transit fetches** the arms count 11 (Linux 5,000),
  10 (Windows 10,000) and 11 (Windows 5,000): each still stands.
- **Whole fetches took the link's time.** At 20,000 they ended 167.2 to
  171.3 s in on Linux and 168.1 to 189.5 s on Windows; at 10,000, 337.8
  to 364.9 s and 333.9 to 391.3 s. The response's payload reached the
  reader at 17,527 to 17,957 and 15,852 to 17,866 bytes a second at
  20,000, and 8,232 to 8,889 and 7,674 to 8,992 at 10,000: Tor's cells
  and TLS take the rest of the link.
- **The reader still saw long silences on a link that was not idle.** A
  whole fetch at 10,000 on Linux went up to 23.2 s without a byte; on
  Windows at 10,000 the fetches the cuts could belong to went 19.6 to
  29.4 s.
- **At 5,000 both holders cut early.** Payload reached the reader at
  2,675 to 4,415 bytes a second. The holders' stall rule ended 19 of the
  24 fetches and the whole-response bound three more. The requester's
  Tor saw the holder's side end 17 of those streams early, with the body
  short: 144.5 to 274.9 s into the fetch on Linux and 127.4 to 575.2 s on
  Windows. The requesters had received 491,042 to 2,647,964 bytes. At that link no fetch could have been whole: the registration
  expected the arm to end at a 600 s bound, and `stall_cuts` not to
  move.
- **At 10,000 the Windows cuts sat on the worse circuits.** Two of the
  three cuts belong to fetches in the namespace whose link carried
  5.9 MB in the arm, 41 % of what the link could carry. The third belongs
  to one of two fetches that started together, one in that namespace and
  one in the namespace whose link carried 12.7 MB (89 %). Both of those
  circuits were later destroyed, and the join cannot tell which fetch was
  cut. The namespace whose link carried 13.5 MB (95 %) had no cut. On
  Linux the three links carried 13.5 MB to 13.7 MB each, about 95 %, and
  nothing was cut.

### What held the holder on the slow circuit (one Linux fetch, not counted)

The diagnostic fetch ran at 5,000 bytes a second on the Linux holder and
was cut by the stall rule 355.2 s in, after 1,732,834 bytes reached the
reader. Its sockets, sampled twice a second:

- **The holder's socket was acknowledged in steps of 94,336 bytes**:
  after a first burst and a step of 29,696, fifteen steps of exactly
  94,336, 11.9 to 28.1 s apart, most about 20 s. Between steps it held
  130,624 to 174,848 bytes, none of them sent: everything it had sent
  was acknowledged, and the kernel counted the socket limited by the
  receiver's window for all of its busy time (`rwnd_limited` 100 %).
  It was probing a closed window, its backoff climbing to 6 before each
  step: about 13 s between probes.
- **Tor's side read in bursts, and its memory stayed at its limit.**
  Its receive memory read 95,296 bytes at every sample from the second
  step on. Tor took what it had not read in reads of 15,936 bytes (32
  cells' payload) or two or three times that, one to four reads between
  steps and up to 15.1 s apart, from about 94,000 bytes down to between
  128 and 46,528; the next step came whether or not it had emptied.
- **The last step came at 325.5 s, and the cut at 355.2 s**, 29.7 s
  later.

What follows is a reading of those figures, not something measured
directly. Tor read the loopback socket in bursts, at about the pace
the circuit took the data. The window the holder saw opened in lumps of
about one receive buffer, and the holder learned of each at its next
zero-window probe. So the holder's writes waited about one lump's drain
through the circuit plus a probe interval each time, about 20 s at
5,000 bytes a second and about half that at 10,000, and a circuit's own
pauses push some waits past 30 s. §8 item 1's inference (on a slow
circuit only a full congestion window or cell queue stops the holder's
Tor, and each SENDME restarts it) fits Tor's 32-cell reads, but it does
not reach the holder: between Tor and the holder is the loopback socket,
whose window opened only in lumps. It is one fetch, on Linux; the
Windows holder's lump and probe are not measured.

## What this decides

The gate for `RQP-Q3` is read on this record and BA-T60 together, with
the pinned Tor's stop and resume thresholds (§8 item 1). Two readings
of the slow-circuit arms are open, and this record does not choose
between them:

- **The rule cut honest requesters.** Every requester in part (b) read
  every byte it was given, and the stall rule ended 19 of 24 fetches at
  5,000 bytes a second on both holders, the holder's side ending 17 of
  those streams before 600 s, and 3 of 12 at 10,000 on Windows. No XOFF
  was sent: the holder's socket went 30 s without room while its reader
  was waiting. By the registration's own words, a stall cut in any arm
  of (b) answers `RQP-Q3`: the rule cuts an honest requester on a slow
  circuit. The registration also expected `stall_cuts` not to move at
  5,000; it moved 19 times.
- **The cuts fell where the fetch could not succeed, or on failing
  circuits.** At 5,000 no fetch could be whole inside the client's own
  600 s; the stall rule ended them sooner than the bound would have. At
  10,000 the Linux holder cut nothing on links that ran full, and of
  the Windows holder's three cuts, two came on the namespace whose link
  sat idle most of the arm and the third on a circuit later destroyed.
  At 10,000 bytes a second and above, no circuit that stayed up on a
  link that ran near full was cut, on either holder.

What the paced arms add:

- **The cut follows how long Tor holds the stream closed to the holder,
  not the holder's system.** On one reader the two holders' counts
  match within a fetch an arm, and the Linux holder's at 20,000 and
  10,000 are BA-T60's Windows counts. On both holders every paced cut
  can be given a fetch of its own on which the requester's Tor began an
  XOFF 27 to 31 s before the cut.
- **The whole-response bound ended connections only on the slowest
  link**, three in part (b) at 5,000; never on a paced reader.

## Not counted

- **Arms run on the cumulative relay.** The Linux holder's paced arms
  first ran before Rick's relay fix, on the cumulative deadline. They
  are kept and not counted, as the registration said.
- **Arms read with a stale totals file.** A totals file from an earlier
  run of the same arm label gave false differences in the first Linux
  paced arms; the driver now deletes the file before each read, and
  those arms were run again. The first runs are kept and not counted.
- **The diagnostic fetch** above.

## Not run

- **The Windows holder's sockets.** The lump and the probe were read on
  the Linux holder only; on Windows they are not measured.
- **Any change to the rule, the socket's buffers or the holder.** This
  record measures; it proposes nothing.
- **The staked persona on alpha.14's testnet**, read through
  `staking_info` (§8 item 1's second run). It follows.
- **More than one requester host, one day, and these three circuits a
  namespace.**

## Captures

[`serve_pace_linux_slow_circuit_20261226_captures/`](serve_pace_linux_slow_circuit_20261226_captures/):

- `rows.tsv`: one requester row per fetch, every part, in the columns
  the probe's header names.
- `counters-before-*.txt` and `counters-after-*.txt`: each holder's
  totals around each arm.
- `cut_join.txt`: the join as above; `cut_join_greedy.txt`: the first
  join, kept; `join_ambiguity.txt`: for each move, every fetch whose
  span could take it.
- `holds.txt`: each fetch's XOFF holds, from its requester Tor's
  records, and the check that every paced cut can be given a fetch of
  its own with an XOFF 27 to 31 s before it.
- `links.txt`: each shaped link's bytes sent, packets and drops per arm.
- `sockets_diagnostic.txt`: the diagnostic fetch's socket samples,
  reduced to the step table above.
- `stopped-linux.txt` and `stopped-windows.txt`: each holder's end and
  final totals. The onions were dropped.
- `SHA256SUMS`.

The raw Tor records carry relay addresses and the onions; they are kept
in the Foundation's internal records, not here.
