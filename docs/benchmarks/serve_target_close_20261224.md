# The serve target: a close with unread bytes, and the room probe on FreeBSD. Runs of 2026-12-24

**State of this record: run 2026-12-24 on Linux (both parts, three
probes), on macOS (both parts, the first probe) and on FreeBSD (the two
ends alone). No Tor was run on FreeBSD: none is pinned for it and none
is installed on the host. FreeBSD through its packaged Tor ran on
2026-12-25, in
[`serve_target_freebsd_tor_20261225.md`](serve_target_freebsd_tor_20261225.md).** These are items of the serve target build's pre-flight
([`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) §10). They
were not registered before the run: they are design probes with no gate
of their own, and no constant is derived from them.

## What was asked

1. `SERVE_TARGET_SOCKET.md` §5.3: the endpoint's drain before a close
   (`close_gracefully`) exists because a TCP socket closed with unread
   bytes sends a reset that discards the response still queued. What
   does the far end of a Unix stream socket get, and does the requester
   behind Tor lose the response? A Unix peer that loses it is what puts
   the drain on the Unix path too.
2. The same question for bytes that arrive after the server has closed.
   Today's fetch client sends nothing after its request. An
   acknowledgement
   ([`REQUESTER_PROGRESS.md`](../design/REQUESTER_PROGRESS.md), `RQP-1`)
   is such a byte.
3. The room probe of
   [`serve_target_room_20261224.md`](serve_target_room_20261224.md) on
   FreeBSD, which that record did not have.

## Method

`unix_close.py`, Python, standard library only. A server reads a 64-byte
request line and no more, writes a body, and closes. The request line
names the arm:

- **the body:** 1,120 bytes, or 1,048,576, which is more than a socket
  holds;
- **the unread bytes:** none; or 4,096 bytes sent with the request line,
  which the server waits for and does not read (`before`); or 4,096
  bytes sent late (`after`): the requester reads the body up to a tail,
  stops, waits, sends them, waits again and reads on. The tail is 4,096
  bytes, and through Tor also 262,144. Each row says in how many of its
  requests the server had finished before the late bytes were sent;
- **the close:** `plain`; `shut`, the write half shut down and then
  closed at once; `drain`, the write half shut down, then reads until
  the far end closes or 2 s pass, then closed. The drain is what
  `close_gracefully` does.

Two more files are the same probe with other closes, each run on its
own after the first had shown what it showed:

- `unix_close_wait.py` runs `drain` and `wait`: the write half shut
  down, then reads until the far end closes, 120 s at most. It asks
  whether a server that keeps reading loses what the 2 s drain loses.
- `unix_close_hold.py` runs `wait` and `hold`: nothing is shut down
  after the body; the server reads until it has the late bytes (or the
  far end closes, or 120 s pass), and only then shuts down and closes.
  So in `hold` the stream is still open when the late bytes are sent.

Each arm runs over a TCP loopback socket and over a Unix stream socket
(mode 0600 in a 0700 directory, a 67-byte path). The requester reports
how much of the body it got and how its read ended.

**Part 1** is the two ends alone, 20 requests an arm. **Part 2** starts
a Tor with a fresh data directory, publishes one onion over the TCP
target and one over the Unix target, and makes the same requests through
that Tor's SOCKS port, 10 an arm. The server's far end is then Tor, and
the requester is behind a circuit. A request that fails before the onion
answers is retried and counted apart. One did, on the `hold` run; its
row names it.

The arms with no unread bytes must lose nothing, in every table.
`unix_close.py`'s tables also carry the control that the probe can see
a loss: the TCP arms with unread bytes and a plain close must show one.
`unix_close_wait.py` and `unix_close_hold.py` have no plain close. Their
second control is the late-byte arm they exist to separate, and with
the two ends alone it shows no loss.

The room probe is `sndroom3.py`, byte for byte the file the earlier
record published (SHA-256 `31ff342e…a65523`).

## Environment

| | Linux | macOS | FreeBSD |
| --- | --- | --- | --- |
| Machine | a build VM, x86_64 | the estate's Mac, arm64 | the estate's FreeBSD host, amd64 |
| Kernel | Linux 6.12.117 | macOS 27.0.1 | FreeBSD 15.1-RELEASE-p6 |
| Python | 3.13.5 | 3.9.6 | 3.12.15 |
| Tor | 0.4.9.18, the pinned Expert Bundle 16.0.4, fetched on the machine and checked against `config/tor_pins.json` | 0.4.9.18, a copy of the pinned `macos-aarch64` binary (its SHA-256 is the pin's, `67fa5f82…eb8733`), run as its own process | none: no bundle is pinned for FreeBSD (`TOR_BUNDLE_DISTRIBUTION.md`, `TB-5`), and the host has no Tor installed |
| `unix_close.py` | 20:51:41Z to 21:20:20Z, both parts | 22:35:05Z to 23:11:53Z, both parts | 21:21:40Z to 21:27:54Z, part 1 |
| `unix_close_wait.py` | 21:33:02Z to 21:51:35Z, both parts | not run | not run |
| `unix_close_hold.py` | 21:54:29Z to 22:23:52Z, both parts | not run | not run |
| `sndroom3.py` | in the earlier record | in the earlier record | 20:48:37Z to 20:56:51Z |

On macOS the probe set `TMPDIR=/tmp`. The default temporary directory
makes the socket's path longer than the 104 bytes a Unix socket allows,
and the first attempt stopped there before any Tor ran.

## Results

Whole bodies out of requests made. "Least" is the shortest body any
request of the row got.

### The two ends alone (part 1)

| Unread bytes | Close | Linux, TCP | Linux, Unix | macOS, TCP | macOS, Unix | FreeBSD, TCP | FreeBSD, Unix |
| --- | --- | --- | --- | --- | --- | --- | --- |
| none | any | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| before | plain | 0/20, least 127,104, read ends in a reset | 20/20, read ends in a reset after the body | 5/20, least 923,252 | 20/20, plain end | 20/20 | 20/20, plain end |
| before | shut | 0/20, least 127,104 | 20/20, reset after the body | 4/20, least 923,252 | 20/20, plain end | 20/20 | 20/20, plain end |
| before | drain | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |
| after, 4,096 unread | plain, shut | 20/20 | 20/20, the late write fails (`EPIPE`) | 20/20 | 20/20, the late write fails | 20/20, reset after the body | 20/20, the late write fails |
| after, 4,096 unread | drain | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 | 20/20 |

1 MiB body. The 1,120-byte body was whole in every arm on all three
systems.

- **On Linux the Unix socket loses nothing.** The far end reads every
  byte and then gets a reset where TCP's far end loses most of the body.
  Shutting the write half first changes nothing on the Unix socket: the
  reset still follows the body.
- **On macOS and FreeBSD the far end of a Unix socket closed with
  unread bytes reads to a plain end, not a reset.** On FreeBSD nothing
  is lost over either transport; on macOS TCP loses as on Linux, if
  less.
- **On FreeBSD the TCP control shows no loss with the two ends alone.**
  That is FreeBSD's close, not a fault of the probe: the same file shows
  the loss on Linux.

### Through the pinned Tor, Linux (part 2)

macOS is in the next section.

| Unread bytes | Close | TCP target, 1,120 | TCP target, 1 MiB | Unix target, 1,120 | Unix target, 1 MiB |
| --- | --- | --- | --- | --- | --- |
| none | any | 10/10 | 10/10 | 10/10 | 10/10 |
| before | plain | 0/10, 996 each | 0/10, least 126,970 | 0/10, 996 each | 5/10, least 1,048,270 |
| before | shut | 10/10 | 0/10, least 126,970 | 0/10, 996 each | 3/10, least 1,048,290 |
| before | drain | 10/10 | 10/10 | 10/10 | 10/10 |
| after, 4,096 unread | any | | 10/10 | | 10/10 |
| after, 262,144 unread | plain | | 6/10, least 914,090 | | 1/10, least 908,336 |
| after, 262,144 unread | shut | | 5/10, least 910,086 | | 0/10, least 913,676 |
| after, 262,144 unread | drain | | 4/10, least 915,914 | | 4/10, least 903,718 |

In every `after` row the server had finished before the late bytes were
sent, 10 times in 10. The run moved 228,156,082 body bytes through Tor.
Tor printed one warning, about its open control port.

- **Behind Tor, a Unix target closed with unread bytes loses the end of
  the response.** The kernel delivers every byte and then a reset
  (part 1). Tor is the far end, and it loses what it had not yet sent
  on: 124 bytes of the small body, which is the part that does not fill
  a relay cell (996 is two cells of 498), and up to 306 bytes of the
  large one.
- **The drain prevents it**, 10 in 10 in each of the four `before`
  cells.
- **Shutting the write half first does not help on the Unix socket.**
  It saves the small body on TCP and nothing else.
- **Bytes the requester sends after the stream has ended cost it the
  end of the body**, over either transport and whatever the close was.
  With 262,144 bytes unread the requester got about 905,000 to 916,000
  of 1,048,576 in the short requests, and its read mostly ended in a
  reset. With only 4,096 bytes unread, every body was whole.

### Through the pinned Tor, macOS (part 2)

| Unread bytes | Close | TCP target, 1,120 | TCP target, 1 MiB | Unix target, 1,120 | Unix target, 1 MiB |
| --- | --- | --- | --- | --- | --- |
| none | any | 10/10 | 10/10 | 10/10 | 10/10 |
| before | plain | 0/10, 996 each | 0/10, least 279,378 | 10/10 | 10/10 |
| before | shut | 0/10, 996 each | 0/10, least 302,784 | 10/10 | 10/10 |
| before | drain | 10/10 | 10/10 | 10/10 | 10/10 |
| after, 4,096 unread | any | | 10/10 | | 10/10 |
| after, 262,144 unread | any | | 10/10 | | 10/10 |

The run moved 241,851,292 body bytes through Tor. In every `after` row
the requester's read ended in a reset after the whole body.

- **On macOS the Unix target loses nothing**, under any close: its
  socket gives Tor a plain end, so Tor's read does not fail.
- **On macOS the late bytes cost nothing either**, over either
  transport, where on Linux they cost the end of the body. So both
  losses are Linux's: a Unix socket closed with unread bytes resets its
  far end there, and a requester's socket closed by its Tor with the
  requester's bytes unread loses what the kernel still held for it.

### Where the late bytes do their damage, Linux, through the pinned Tor

1 MiB body; the late bytes sent with 262,144 bytes of it still unread
at the requester.

| Close | Server done before the late bytes | TCP target | Unix target |
| --- | --- | --- | --- |
| `drain` (2 s), `unix_close_wait.py` | 10/10 | 6/10, least 914,380 | 5/10, least 915,626 |
| `wait` (reads until the far end closes), `unix_close_wait.py` | 10/10 | 4/10, least 914,572 | 7/10, least 912,914 |
| `wait`, `unix_close_hold.py` | 10/10 | 0/10, least 916,330 | 0/10, least 914,982 |
| `hold` (the stream open until the late bytes are read), `unix_close_hold.py` | 0/10 | 10/10 | 10/10 |

Every other arm of the two runs was whole, 20 of 20 alone and 10 of 10
through Tor; one request of one arm failed before the onion answered
and was retried.

- **A server that keeps reading does not save the body.** In `wait`
  the late bytes never meet a closed socket or a failed write on the
  server's side, and the body is still lost.
- **A stream still open when the late bytes are sent loses nothing.**
  `hold`, 10 in 10 on both transports, where the same run's `wait`
  lost it 10 in 10.

So the loss is not at the server's socket. It happens once the server
has ended the stream: Tor turns the server's end of file into the
stream's end, and the bytes the requester sends after that cost it the
part of the body it had not yet read.

### Why, in Tor

The Tor lane read the source of 0.4.9.14; the lines are not checked
against 0.4.9.18, and the kernel's part is not checked against kernel
source.

- **Unread bytes at the server's close** (the `before` rows). When a
  read on the service-side connection returns an error, the service's
  Tor ends the stream and closes that connection at once without
  flushing, before the calls that package what its buffer holds into
  cells. A Unix socket closed with unread bytes gives its far end every
  byte and then a reset (part 1), and that reset is the error. So what
  the service's Tor had read and not yet packaged, the part that does
  not fill a cell, is dropped.
- **Bytes the requester sends after the stream has ended** (the `after`
  rows). The requester's own Tor, on the stream's end, marks the
  requester's SOCKS connection to be closed once flushed and stops
  reading it. It then closes that socket as soon as its buffer has gone
  into the kernel, without waiting for the requester to take it. Closed
  with the requester's late bytes unread, the socket is reset, and the
  kernel drops what it still held for the requester. So the loss is on
  the requester's side and does not depend on the server's transport or
  its close, which is what the `wait` rows show.

### The room probe on FreeBSD

A peer reading 5,000 bytes a second for 240 s, the sender's buffer set
to 65,536, the peer setting nothing:

| | The sender's longest wait for room | One refill |
| --- | --- | --- |
| Unix socket | 0.9 s | 65,536 bytes |
| TCP loopback | 5.2 s | 163,440 to 375,904 bytes |

Over the Unix socket the sender never waited for more than its own
buffer to be read, as on Linux and macOS. Both transports are inside the
30 s stall bound on this host; the Unix socket is the one whose room is
bounded by the sender's buffer.

## What this decides

1. **The drain goes on the Unix path.** §5.3's condition is met on
   Linux: a Unix peer, Tor, loses the response. macOS and FreeBSD do not
   need it, and one endpoint serves all three. "Shut the write half
   down and drop" is the case measured to lose it, 0 in 10 and 3 in 10.
2. **A requester that sends nothing after its request loses nothing**,
   over either transport and with any close: every `none` row is whole.
   That is today's fetch client. The bytes lost in the `before` rows are
   the response to a requester that sent bytes it was not asked for.
3. **Requester progress cannot end the stream as the endpoint does
   today.** An acknowledgement is a byte the requester sends while it
   reads. One sent after the holder has ended the stream costs the
   requester the end of the body; reading on after the end does not
   help (`wait`); keeping the stream open until the acknowledgements are
   read does (`hold`). It is measured on Linux and not on macOS, where
   no loss was seen; a requester on Linux is enough to need the rule. `REQUESTER_PROGRESS.md` §3.10 (`RQP-10`, RULED 2026-12-25) is
   the rule: the holder ends the stream only after it has read every
   acknowledgement the response owes. The same rows say that a client
   that acknowledges, against a holder that does not wait for it, loses
   the end of the response (§3.7 there).

## Not run

- **macOS, the later probes:** `unix_close_wait.py` and
  `unix_close_hold.py` ran on Linux only. On macOS the first probe saw
  no loss to separate.
- **Tor on FreeBSD:** there is no pinned Tor to run; FreeBSD's Tor is
  its package's (`TOR_BUNDLE_DISTRIBUTION.md` `TB-14`). Whether that Tor
  connects to a Unix-socket target, and what it does on the
  close, is not known here. On FreeBSD the far end of a close with
  unread bytes reads to a plain end, which is the case Tor handles
  without loss; a late write fails there as it does on Linux. It ran
  2026-12-25 with the packaged tor
  ([`serve_target_freebsd_tor_20261225.md`](serve_target_freebsd_tor_20261225.md)).
- **Windows.** The serve target there is TCP loopback
  (`SERVE_TARGET_SOCKET.md` §4.2), and the run is item 8 of
  `REQUESTER_PROGRESS.md`'s pre-flight. The Tor lane
  notes that Windows discards an unread receive buffer on a reset, so a
  requester on Windows may lose bytes its Tor did deliver. Not measured.
- **The Rust endpoint.** The probe's server is Python. The build's own
  test of the close is owed with the cutover.
- **Tor's source at 0.4.9.18.** The reading above is of 0.4.9.14.

## Captures

`serve_target_close_20261224_captures/`: the three probes as they ran,
`unix_close.py` (SHA-256 `dc9ed92f…ef6523`), `unix_close_wait.py`
(`a692e7a6…70c89ca1`) and `unix_close_hold.py` (`05c8eec2…b2c47d`);
their Linux outputs `unix-close-linux.txt`, `unix-close-wait-linux.txt`
and `unix-close-hold-linux.txt` (the first three lines of each are the
launcher's hash checks of the bundle, the Tor binary and the probe);
`unix-close-mac.txt`; `unix-close-freebsd.txt`; `sndroom3-freebsd.txt`; and `SHA256SUMS`.
