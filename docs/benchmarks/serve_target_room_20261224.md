# The serve target's room: a Unix socket against TCP loopback. Run of 2026-12-24

**State of this record: run 2026-12-24 on Linux, macOS and Windows.**
It is the measurement
[`SERVE_TARGET_SOCKET.md`](../design/SERVE_TARGET_SOCKET.md) was ruled to
take before the round was written (Rick, 2026-12-23: "yes to the design
round. Measure first"). It was not registered before the run: it is a
design probe with no gate of its own, and nothing is derived from it. The
round's constants are the ones `shekyl-p-serve` already has.

## What was asked

`shekyl-p-serve` cuts a connection when one write finds no room for 30
seconds (`WRITE_STALL_TIMEOUT`), and serves a requester as slow as a whole
shard in `WRITE_TIMEOUT`, 5,000 bytes a second. The sender learns that its
peer is reading only when the kernel reports room in the send buffer. The
question is how long a sender waits for room while its peer reads at that
pace, when the hop between them is

- TCP on loopback, which is what the endpoint binds today, and
- a Unix stream socket.

The peer is the host's own Tor in production. In the probe it is a
process that sets no buffer size, as a Tor that sets nothing has it.

A second question, asked of Tor itself: does the pinned Tor take a Unix
socket as an `ADD_ONION` target, and does a fetch through the onion reach
it.

## What ran

Two scripts, Python's standard library only, in
[`serve_target_room_20261224_captures/`](serve_target_room_20261224_captures/)
with their outputs and a `SHA256SUMS`:

- `sndroom3.py`. The sender has `SO_SNDBUF` 65,536, set on the listener
  for TCP and on the accepted socket for the Unix socket. It is filled
  until it accepts nothing for 200 ms. Then:
  - *wake after wake:* the peer reads in steps of 10,000 bytes, and the
    script records how much it had read when the sender was next told it
    had room; the sender is refilled and the cycle repeats;
  - the same with the peer taking 150,000 bytes at once, which is what the
    slowest pace drains in one stall bound, waiting up to 45 s for room;
  - *the property:* the peer reads 500 bytes every 100 ms for 240 s, the
    sender sends whenever it is told it has room, and the script reports
    the longest stretch in which the sender accepted nothing.

  Room is read with `kqueue` and `EV_CLEAR` where the platform has it,
  which is what the endpoint's runtime uses there, and with `select`
  elsewhere.
- `onion_unix_target.py`. It starts a Tor as its child with a fresh data
  directory, binds a Unix socket of mode 0600 in a fresh directory of mode
  0700, sends `ADD_ONION NEW:ED25519-V3 Flags=DiscardPK
  Port=80,unix:<path>`, waits for a descriptor upload, fetches from the
  onion through the same Tor's SOCKS port, and compares the bytes with
  what the socket's server sent.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Host | a build VM, x86_64, kernel 6.12 (the Tor run), and the development box, x86_64, kernel 6.12 (the socket run) | the estate's Mac, arm64, macOS 27.0.1 | a Windows 11 development machine, x86_64, build 22631 |
| Python | 3.13.5 | 3.9.6 | 3.15.0, which has no Unix socket family: the TCP half alone |
| Tor | 0.4.9.18, the pinned bundle 16.0.4 | 0.4.9.18, the same build | 0.4.9.18, the pinned bundle's `tor.exe` |

## Results

### The property: a peer reading 5,000 bytes a second for 240 s

| Hop | Linux: longest stretch with no room | macOS | Windows |
| --- | --- | --- | --- |
| Unix socket | 26.2 s | 11.9 s | 13.2 s |
| TCP loopback | 25.7 s | **104.6 s** | **213.8 s** |

The stall bound is 30 s. Over TCP the sender went 104.6 s without room on
macOS and 213.8 s on Windows while its peer read without a pause. The
endpoint would have cut that requester on both. On Windows the sender
was given room twice in the 240 s.

The Unix socket's figure is the sender's own buffer draining at the pace:
Linux doubles the size asked for (`socket(7)`, `SO_SNDBUF`) and reports
131,072, and 131,072 bytes at 5,000 a second is 26.2 s; macOS reports
65,536, and the sender was given room every 60,000 bytes, 12 s.

### Wake after wake: bytes the peer read before the sender had room

| Hop, reads | Linux | macOS |
| --- | --- | --- |
| Unix socket, 10,000 at a time | 110,000; 123,152; and the same two alternating | 60,000 in each of six cycles |
| Unix socket, 150,000 at once | 131,072 in each of four cycles | 65,536 in each of four cycles |
| TCP, 10,000 at a time | 70,000; 130,000; 90,000; 100,000; 90,000; 100,000 | 30,000; 270,000; 160,000; 110,000; 270,000; 170,000 |
| TCP, 150,000 at once | 150,000 twice; then **no room for 45 s** after 150,000 and room at 300,000; then 150,000 | 150,000 twice; then twice running **no room for 45 s** after 150,000, after 300,000 and after 450,000, with room at 600,000 |

Over the Unix socket the sender never waited for more than its own
buffer to be read, on either system, whatever the peer did. Over TCP the
figure is the peer's receive buffer's, which the peer's kernel sizes. On
macOS it read 408,300 from the start. On Linux it read 131,072 at the
start; after the peer took 150,000 at once a refill took 2,293,018
bytes, from which the record infers that a buffer had grown, the probe
not having read the sizes again.

**Windows, TCP alone.** With 10,000-byte reads: 70,000; 70,000; 190,000;
130,000; 200,000; 70,000. With 150,000 at once: room at 150,000 once,
then no room through ten 45 s waits and 1,500,000 bytes read, where the
probe gave up. `SO_SNDBUF` and the peer's `SO_RCVBUF` both read 65,536,
and single refills took 65,536 to 2,359,296 bytes: on Windows the size
asked did not bound what the sender's kernel accepted.

The peer's receive buffer as each system reported it: over the Unix
socket 212,992 on Linux and 8,192 on macOS; over TCP 131,072 on Linux and
408,300 on macOS.

**Windows over a Unix socket** (`room-unix-windows.txt`; 04:03:08Z to
04:07:08Z). Python on Windows has no Unix socket family, so the paced
part of `sndroom3.py` was ported to PowerShell 7.6.11 on .NET 10.0.16,
with the same shape: `SO_SNDBUF` 65,536 set on the accepted socket, a
non-blocking sender of 64 KiB blocks, the peer reading 500 bytes every
100 ms for 240 s. The fill took 131,072 bytes. The sender was given room
18 times and sent 1,179,648 bytes, one 65,536-byte block each time, and
its longest stretch with no room was 13.2 s. The port is
`unix_room.ps1`; the copy here takes the account's temporary directory
where the run named its directory outright, and differs in nothing
else.

Earlier runs on the same Mac, with the first two versions of the probe
(TCP alone), set the peer's receive buffer three ways: to half of what it
was given before connecting, as the endpoint's own test does; untouched;
and to 65,536 after connecting. Connected, it read 342,972, 408,300 and
326,848, so none of the three held it. After the first wake the bytes
between wakes were 100,000 to 170,000, 110,000 to 280,000 and 90,000 to
270,000. Those runs' outputs are not among the captures here.

### Tor and a Unix-socket target

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `ADD_ONION … Port=80,unix:<path>` | `250`, with a `ServiceID` | `250`, with a `ServiceID` | `250`, with a `ServiceID` |
| Descriptor upload | seen | seen | seen |
| Fetch through the onion | 1,120 bytes, equal to what the socket's server sent | 1,120 bytes, equal | **failed**: SOCKS reply 5 (connection refused) through 240 s of retries; the socket's server saw no connection |
| Socket path | 67 bytes | 67 bytes | 85 bytes |
| Run | 03:37:04Z to 03:37:19Z | 03:38:56Z to 03:39:09Z | 13:49:49Z to 13:54:07Z |

On Linux and macOS Tor ran as the same account as the socket's owner, and
reached a socket of mode 0600 in a directory of mode 0700.

**Windows: the pinned Tor does not connect to a Unix socket**
(`onion-windows.txt`). Python on Windows has no Unix socket family, so
the socket's server is .NET's, in a child PowerShell 7.6.11
(`unix_listener.ps1`), and the probe is `onion_unix_target_win.py`, which
differs from `onion_unix_target.py` in that server and in where it makes
its directory. The server was listening before Tor started, and a local
client had read its 1,120 bytes from it earlier. Tor answered `250` with
a `ServiceID` and uploaded the descriptor. Then, at each rendezvous, it
logged

```text
[warn] Saw AF_UNIX virtual port mapping for port 80 which is unsupported on this platform. Ignoring it.
```

seven times among the ten warnings the script prints (Tor wrote eleven),
and the server reported no connection. The claim rests on those two: Tor
says it ignores the mapping, and nothing arrived. The run made no fetch
through a TCP-target onion on that machine, so the failed fetch alone
would not show it. The earlier `250` replies with the network off
(`onion-reply-windows.txt`) are the same acceptance of the line and
nothing more.

The probe as committed differs from the file that ran (SHA-256
`982be670…63edccb0`) in two things that change nothing it does: its
opening description names the PowerShell listener, and a Python serve
loop that nothing called there is gone. The listener as committed
carries the Foundation's header, which the file that ran did not, and is
otherwise the same. The output is the saved one with its line endings
made LF, the probe's working directory written `<cwd>` in two lines, and
the launcher's closing "exit 1" line left out.

**A first attempt on the Mac failed before Tor started.** The script made
its directory under the account's default temporary directory, 48 bytes
on that host, and the socket's path came to more than macOS allows a Unix
socket (104 bytes, `sockaddr_un.sun_path`, the terminator included;
Linux's is 108). `bind` answered "AF_UNIX path too long". The run above
set the temporary directory to `/tmp`. The round bounds the path for that
reason (`SERVE_TARGET_SOCKET.md` §4.3).

## What the record does not show

- **Whether any Windows build of Tor connects to a Unix socket.** The
  run shows that the pinned one, 0.4.9.18 as the pinned bundle ships it,
  does not. Tor's source and other builds were not read or run.
- **A real Tor as the peer.** The peer is a script that reads evenly. Tor
  reads as its circuit's windows open. The round's per-system test checks
  the endpoint itself, by bytes read and not by a clock.
- **FreeBSD.** Not run.

## How this began

The estate's Mac ran the whole workspace's tests for the first time on
2026-12-23, and
`serve::tests::invariant::a_requester_at_the_slowest_pace_is_seen_to_read_inside_the_stall_bound`
failed there every time: "150000 bytes were read and the persona saw none
of it". With a timeline printed from the same test, the endpoint saw no
room while the requester read a further 270,000 bytes, and when the
requester took 150,000 at once the endpoint closed the body about 35 s
later with nothing more read. That test stays red on a Mac until the
round's build lands (Rick, 2026-12-23).
