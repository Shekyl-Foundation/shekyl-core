# `SH-15` replayed over BA-T64 and BA-T66. Replay of 2027-01-01

**State of this record: a replay, not a run.** Nothing was fetched
again. It replays the rule `SH-15` builds
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §5.5)
over every write two runs recorded, to give the rule's real cut times
with the lead each transport measured (Rick, 2026-12-28: "§5.5 gives
the real cut times with measured leads"). BA-T65's own replay is
[`serve_pace_pause_20261228.md`](serve_pace_pause_20261228.md)'s
`pace_line.txt`.

## What was replayed

- **BA-T64** ([`serve_pace_unix_sndbuf_20261227.md`](serve_pace_unix_sndbuf_20261227.md)):
  the Unix socket on Linux at effective send buffers of 16,384 and
  32,768, links of 7,000 and 5,000 bytes a second, the 30 s stall rule
  live.
- **BA-T66** ([`serve_pace_windows_tcp_sndbuf_20261228.md`](serve_pace_windows_tcp_sndbuf_20261228.md)):
  Windows over TCP loopback at 16,384 and 65,536, unshaped and links of
  7,000 and 5,000, the 30 s stall rule live.

A link's rate is what the shaper let through, Tor's cells included. At
5,000 bytes a second of link a requester of BA-T64's 16,384 holder read
3,685 to 4,382 bytes a second of response (its `fetches.txt`,
"payload").

## Method

`replay.py` reads each fetch's holder connection from the run's fetch
join and that connection's `waits-<conn>.tsv`, one line per `write`:
the time it returned, how long it waited, the bytes it took. Each write
is given the deadline `write_bounded` computes: the earlier of its start
plus `P` (120 s) and the instant the pace line reaches the bytes
accepted before it, the line being 3,000,000 × (t − 120) / 480 bytes at
t seconds from the response's first write, and never cutting at or
after 600 s. A write that returned after its deadline is a cut at the
deadline only when it had already begun. `timeout_at` polls the write
first, so a write that starts at or after the deadline and finds the
socket writable is not a cut, and the line moves on with the bytes it
took. A write that was waiting when the deadline passed is a cut there
on a prompt poll. A poll that does not run until the socket is ready
accepts the write (`SH-3`); the capture records no poll time. Every cut
in this replay is a write that was already waiting. Both runs had the
30 s rule live, so a connection that rule cut has no record past the
cut: the replay says only that `SH-15` had not cut it by then
(`no-cut-before-its-end`).

## Results

| Run | Holder | Link | Fetches | `SH-15` | At (s from the first write) | Then |
| --- | --- | --- | --- | --- | --- | --- |
| BA-T64 | Unix, 16,384 | 7,000 | 11 | whole | 460.1 to 491.4 | whole |
| BA-T64 | Unix, 16,384 | 5,000 | 11 | slow cut | 366.4 to 463.4, median 426.7 | whole-response cut at 600 s |
| BA-T64 | Unix, 32,768 | 7,000 | 9 | whole | 458.2 to 485.0 | whole |
| BA-T64 | Unix, 32,768 | 5,000 | 10 | slow cut | 376.9 to 471.3 | whole-response cut at 600 s |
| BA-T66 | Windows, 16,384 | unshaped | 12 | whole | 3.5 to 9.2 | whole |
| BA-T66 | Windows, 16,384 | 7,000 | 12 | whole | 408.0 to 414.9 | whole |
| BA-T66 | Windows, 16,384 | 5,000 | 12 | whole at the holder | 573.4 to 586.3 | whole at the holder; no requester finished |
| BA-T66 | Windows, 65,536 | unshaped | 12 | whole | 4.4 to 8.7 | whole |
| BA-T66 | Windows, 65,536 | 7,000 | 11 | whole | 407.4 to 441.7 | whole |
| BA-T66 | Windows, 65,536 | 5,000 | 10 / 2 | whole at the holder / slow cut | 576.7 to 588.4 / 539.4 and 560.4 | whole at the holder; the two were whole-response cuts |

No replayed connection met a pause cut: outside the 30 s rule's own
cuts, the longest wait in either run was 28.83 s. Seven connections
ended before `SH-15` cut them: the 30 s rule's six cuts in BA-T64 and
one peer gone in each run.

**The lead.** What the holder's socket has accepted and the requester
has not read. It decides which side of the line a requester falls:

- **Unix, 16,384, at 5,000:** 107,332 to 182,636 bytes accepted and
  not read when the 600 s bound ended each of BA-T64's eleven fetches
  (the holder's bytes written, less the requester's bytes received).
  That is the holder's Tor reading ahead of its circuit. It is why a
  requester reading about 4,300 bytes a second is cut at 366 to 463 s
  and not at the 384.6 s of no lead.
- **Windows, 16,384, at 5,000:** 315,153 to 347,025 bytes (BA-T66), and
  up to 502,964 at 65,536. The kernel accepts far past the size asked,
  and with that lead the holder's bytes accepted reach the whole response
  before the line does: the holder counts the response whole at 573 to
  586 s, and the requester, about 65 s of its link behind, is ended by
  its own 600 s bound.

## What it does not show

- **A requester that stops reading with its circuit up.** Neither run
  had one; the pause part of the rule is what ends it, at `P`.
- **The rule live.** The acceptance run with the rule live is `SH-15`'s
  own (§10 item 5).

## Captures

[`serve_pace_sh15_replay_20270101_captures/`](serve_pace_sh15_replay_20270101_captures/):

- `replay.py`: the replay. Its inputs are the two runs' fetch joins
  (BA-T64's is in this repository; BA-T66's `fetches.txt` and both runs'
  `waits-<conn>.tsv` files are in the runs' raw evidence).
- `replay.tsv`: every connection replayed: the run, the fetch, the
  holder connection, how it ended then, how `SH-15` ends it, when, the
  bytes accepted by then, and its longest wait.
