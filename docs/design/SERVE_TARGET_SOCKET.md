# The serve target: a Unix socket between the serving host and its Tor

**Status:** OPEN, Round 0 (rule 126) — PROPOSED 2026-12-24. Rick ruled
the round's frame on 2026-12-23 (§0.2) and its five questions on
2026-12-23, on the pull request (§8): `SH-Q1`(a), `SH-Q3`, `SH-Q4` and
`SH-Q5` are RULED. `SH-Q2` and `SH-Q1`(b) are RULED on the Windows
measurements (Rick, 2026-12-24, §4.2): Windows stays on TCP loopback,
its host serves only the Tor it launched (`SH-14`), and Windows serving
is not held: until requester progress, a round of its own, is built, a
slow requester can be cut there (Rick, 2026-12-24).
The Unix-side build is authorized (Rick, 2026-12-24): the new socket
crate, then the rest of the pre-flight, as `SH-4` to `SH-13` propose
it. It does not wait for Windows. Nothing is built yet. Rick ruled on
2026-12-27 how the pre-flight's diagnostic fetch over the Unix socket
runs and what the cutover's acceptance is, the macOS release line, and
the send buffer's wording (§10). The diagnostic ran on 2026-12-27
(§10 item 2, `BA-T63`). On its result Rick ruled the same day that the
Unix socket is run again at send buffers of 32 KiB and 16 KiB before
the first production commit (`BA-T64`), that `SH-Q4`'s buffer is the
size that run selects, and what the cutover's acceptance must show
(§5.2, §10). That run was made on 2026-12-27: no size met the 7,000
bytes-a-second bar (§10 item 2). On its result Rick ruled the same day
that the effective send buffer is 16,384 bytes, amended the acceptance
bar (§10 item 3), started the Windows measurement over TCP at 16,384
and 65,536 (§10 item 2), and proposed that the holder cut a requester
early when it is not progressing, in two parts on the bytes accepted
from the holder, a pace and a pause (`SH-15`, §5.5). The
pause's bound was measured first (`BA-T65`, 2026-12-28): the longest
pause of a whole fetch was 81.57 s. On those figures Rick ruled
`SH-15` on 2026-12-28: `P` = `A` = 120 s, the fetch client's own bound
is `P`, and `P` is an Assumption whose probe is the alpha.14 testnet's
cut counters (§5.5). The cutover is built first, then `SH-15` (§10).
The cutover and `SH-14` are merged. `SH-15` is built (2027-01-01, §5.5
"As built"), and its acceptance run, with the rule live, ran on the
merged head and is accepted, closing its alpha.14 gate (`BA-T68`; Rick,
2027-01-01; §10 item 5).

**Decision authority:** this document proposes; Rick rules.

**Pinned sha:** `27eca1d13ccabe38f1fe600c026ebcab1f26cf8d` (`dev`,
2026-12-24). Every `path:N` below was read at this sha. Paths are
relative to `rust/`.

**Identifiers:** decisions continue the `SH-` family
([`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2) at `SH-4`;
questions are `SH-Q1…SH-Q5`.

**Written against `shekyl-p-host`, not the wallet** (Rick, 2026-12-23).
The serving host runs in the wallet today and moves to the staking
service in alpha.14 ([`STAKING_SERVICE.md`](STAKING_SERVICE.md) STS-Q1,
STS-Q5). "The host's account" below is the account the serving host runs
under: the wallet's user today, the service's own account then.

---

## 0. The round in one page

### 0.1 What is wrong

`shekyl-p-serve` cuts a connection when one write finds no room for 30
seconds, and is built to serve a requester as slow as 5,000 bytes a
second. On macOS it cuts a requester that reads at that pace. A sender
over TCP learns that its peer is reading only when the peer's kernel
reopens its receive window, and macOS reopened it after 110,000 to
280,000 bytes had been read. At 5,000 bytes a second the upper figure is
56 seconds. Measured with the peer reading at that pace for four minutes,
the sender went 104.6 seconds without room
([`serve_target_room_20261224.md`](../benchmarks/serve_target_room_20261224.md)).
A Mac serving host therefore serves nobody slower than about 9,300 bytes
a second, against that peer, which read the socket directly; it was not
measured through Tor (§10, the release line).

**Windows measured worse, after the frame was ruled.** The same probe on
Windows 11 went 213.8 seconds without room, and once found none after
the peer had read 1,500,000 bytes. §4.2 and `SH-Q2` carry what follows
from that for Windows.

The fault is not macOS's alone. The endpoint's own comment records the
same limit on Linux for a peer whose receive buffer has grown
(`shekyl-p-serve/src/serve.rs:228`). TCP puts the peer's window policy
between the sender and the fact it is trying to read, on a hop that never
leaves the machine.

A second fault, on every system: the endpoint is a TCP port on
`127.0.0.1`. Any process on the machine, under any account, can connect
to it without Tor, ask for a shard, and learn from the answer that a
persona runs on this host and which shards it holds.

### 0.2 The frame, as ruled

Rick, 2026-12-23, in three messages. These are the round's inputs, not
its proposals:

1. Yes to the design round; measure first (done: the record above).
2. On Unix systems, Tor reaches `shekyl-p-serve` through a Unix socket in
   a 0700 directory owned by the host's account, named by a derived hash
   as `RT-O10` does, because macOS caps socket paths at 104 bytes.
3. Windows stays on TCP loopback.
4. No fallback between the two: a persona that cannot make its socket
   does not start.
5. Stale socket files are removed at start, inside that directory only.
6. The round says how the managed Tor gets access to the directory.
7. The stall rule (30 s, 5,000 bytes a second) is unchanged. Its
   assertion is restated for the Unix socket, and a test on each
   operating system checks that a reader at 5,000 bytes a second is never
   cut.
8. The second reason is stated (§0.1's last paragraph), and hard
   invariant 4 becomes "only the owner can reach the serve target".
9. The serving host publishes only through the Tor it launched. Any other
   Tor fails the persona's start; an outside Tor needs a reopen.
10. The serving host's hard invariants are recorded as one numbered list,
    1 and 2 included, in the custody boundary's design document. Code
    comments cite it.
11. The owner-only socket bind, the stale-socket check and the 0700
    directory are reused from `shekyl-rpc-transport` and
    `shekyl-os-account`. If they do not fit as written they move to a
    shared crate; they are not copied.
12. The directory belongs to the account the serving host runs under, and
    the Tor it publishes through is that host's own child.
    `STAKING_SERVICE.md` states that the service launches its own Tor as
    its child under the service account, and this round cites that line
    (§3, "its own Tor").
13. Until the build lands, the Mac test stays red. The 9,300 bytes a
    second floor, a lab peer's figure (§0.1), is recorded as a known
    alpha.14 limit only if the fix misses the cut.

### 0.3 What the round proposes

| Item | Proposal | Where |
| --- | --- | --- |
| `SH-4` — PROPOSED | On Linux, macOS and FreeBSD the serve target is a Unix stream socket, and the onion's port line names it | §4.1 |
| `SH-5` — RULED (`SH-Q2`) | Windows stays on TCP loopback, because the pinned Windows Tor does not connect to a Unix socket. Windows serving is not held; slow requesters can be cut there until requester progress is built | §4.2 |
| `SH-6` — PROPOSED | The socket lives in the host account's runtime directory, never under a data directory, and its path is bounded | §4.3 |
| `SH-7` — PROPOSED; its input RULED (`SH-Q3`; the network's name, Rick 2026-12-29) | The socket's name is the persona's onion address framed under the network's name, and exists only in a directory the host has verified | §4.4 |
| `SH-8` — PROPOSED | A stale socket is replaced; a live one refuses the start; nothing else in the directory is touched | §4.5 |
| `SH-9` — PROPOSED | No fallback. A start carries the refusal its layer already has: no runtime directory, `PortLinePath`'s constructor, or `OwnerSocketRefusal`. Tor's reply stays a publish error | §4.6 |
| `SH-10` — PROPOSED | The host publishes through the Tor it launched: the driver's `Forward`, sent on that incarnation's asker | §4.7 |
| `SH-11` — PROPOSED; its buffer RULED (`SH-Q4`) | The stall rule is unchanged (until `SH-15` replaced it); `SEND_BUFFER_BYTES` is the effective buffer; the assertion and the tests are restated | §5 |
| `SH-15` — RULED (Rick, 2026-12-28) | The holder cuts a requester that is not progressing: the response stays ahead of a line that reaches the whole shard at 600 s after a 120 s start allowance (the pace), and no bytes accepted for `P` = 120 s ends the connection (the pause), which replaces the 30 s stall bound; the fetch client's bound is `P`. Built 2027-01-01 | §5.5 |
| `SH-12` — RULED (`SH-Q1`(a)) and recorded | The hard invariants are one numbered list in `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.6.1 | §6 |
| `SH-13` — PROPOSED; its crate RULED (`SH-Q5`, amended 2026-12-25) | The socket helpers move to a new small crate for the owner-only socket; the pipe's helpers stay in `shekyl-win-sec` | §4.8 |
| `SH-14` — RULED (`SH-Q2`); verified on Windows, closed (Rick, 2026-12-25) | On Windows the host accepts a connection only when its other end belongs to the Tor the host launched, and closes any other before reading | §4.2 |

---

## 1. What is there now

Read at the pinned sha.

**The endpoint.** `shekyl-p-serve` binds `127.0.0.1:0` and sets
`SO_SNDBUF` to `SEND_BUFFER_BYTES`, 64 KiB, on the listening socket, which
accepted sockets inherit (`shekyl-p-serve/src/serve.rs:293`, `:296`). It
publishes its address as a `SocketAddr` (`serve.rs:307`, `:447`).
`handle_connection`, `close_gracefully` and `read_head` take a
`TcpStream` (`serve.rs:555`, `:616`, `:1112`); `write_bounded`, which
holds the stall rule, is generic over its stream (`serve.rs:1093`).

**The stall rule.** `WRITE_TIMEOUT` is 600 s and `WRITE_STALL_TIMEOUT` is
30 s (`serve.rs:189`, `:207`). The slowest pace the send buffer is
sized for is a whole shard in `WRITE_TIMEOUT`. A constant assertion requires twice
`SEND_BUFFER_BYTES` to drain inside the stall bound at that pace
(`serve.rs:236`); the reasoning in the comment above it is Linux's.

**The onion's target.** `OnionPort` holds a virtual port and a
`SocketAddr`, its one constructor refuses an address that is not
loopback, and it renders `Port=<virtual>,<address>`
(`shekyl-tor-control-client/src/control/onion.rs:199`, `:211`, `:223`).
`shekyl-p-host` checks the endpoint's address is loopback before it hands
it over (`shekyl-p-host/src/host.rs:540`), and the supervisor checks
again (`shekyl-tor-supervisor/src/ephemeral/asker.rs:145`). Nothing in
the tree renders a `unix:` target. The daemon's P2P onion uses the same
`OnionPort` and stays on TCP.

**The host's Tor.** The managed Tor is a child of the process that
launches it, with no option that changes its user, a blank torrc, and a
control connection that is an inherited socket pair and no listener
(`shekyl-tor-control-client/src/control/launch.rs:191`). It runs as the
host's account. A Tor the process did not launch has a variant in the
launch type (`shekyl-tor-control-client/src/control/actor.rs:640`), and
only tests construct it.

**The hard invariants.** Code comments cite "hard invariant 3" (no
`Detach` flag, `control/onion.rs:658`) and "hard invariant 4" (loopback
only, `shekyl-p-host/src/host.rs:228`, `:538`). A commit message of
2026-08-03 cites "hard invariant 7" (two personas indistinguishable at
the header level). No document holds the list, at any commit. The nearest
written list is the unnumbered "Privacy invariants" in
`shekyl-p-serve`'s crate documentation.

**The socket helpers.** Every Shekyl listener that binds a Unix socket
does it through `bind_owner_only_socket`
(`shekyl-owner-socket/src/socket.rs:295`): the directory is
checked to be this account's alone, what is at the path is replaced only
when `may_replace_socket` allows it (`socket.rs:93`), the socket is bound
in the held directory and narrowed to mode 0600 before it listens. The
directory's check and its creation at mode 0700 are `shekyl-os-account`'s.
The account's session directory is `/run/user/<uid>` on Linux and
`confstr(_CS_DARWIN_USER_TEMP_DIR)` on macOS, and FreeBSD has none
(`shekyl-os-account/src/lib.rs:96`).

---

## 2. What was measured

The record is
[`serve_target_room_20261224.md`](../benchmarks/serve_target_room_20261224.md).
In short, with the sender's buffer at 65,536 and the peer setting
nothing:

| A peer reading 5,000 bytes a second for 240 s: the sender's longest wait for room | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Unix socket | 26.2 s | 11.9 s | 13.2 s (a port of the probe's paced part to .NET) |
| TCP loopback | 25.7 s | 104.6 s | 213.8 s |

Over the Unix socket the sender never waited for more than its own buffer
to be read, whatever the peer did: 131,072 bytes on Linux, which doubles
the size asked for, and 65,536 on macOS. Over TCP the wait was the peer's
receive buffer's, and no setting of that buffer held it on macOS. On
Windows the sender's own buffer did not hold either: with 65,536 asked
and read back, one refill took 2,359,296 bytes.

The pinned Tor, 0.4.9.18, answered `250` to
`ADD_ONION … Port=80,unix:<path>` on Linux and on macOS, and a fetch
through the onion returned the socket's bytes on both.

The pinned Windows Tor also answers `250`, with a `ServiceID`, to the
Unix-socket port line, and uploads the onion's descriptor. It does not
connect to the socket. At each rendezvous it logs "Saw AF_UNIX virtual
port mapping for port 80 which is unsupported on this platform. Ignoring
it.", the listener sees no connection, and the fetch fails (§4.2). On
that build the `250` means the line parsed, and nothing more.

On FreeBSD the same probe gave 0.9 s over the Unix socket, with every
refill the sender's own 65,536 bytes, and 5.2 s over TCP loopback
([`serve_target_close_20261224.md`](../benchmarks/serve_target_close_20261224.md)).
FreeBSD's packaged Tor (`TOR_BUNDLE_DISTRIBUTION.md` `TB-14`), 0.4.9.13,
answers `250` to the Unix-socket port line, connects to the socket and
carries the fetch: every request that sent nothing after its request
got its whole body
([`serve_target_freebsd_tor_20261225.md`](../benchmarks/serve_target_freebsd_tor_20261225.md)).

Not measured: a real Tor as the slow peer on any system.

---

## 3. Why a Unix socket, and not a longer bound

The stall rule asks one question of the kernel: has the peer taken
anything. Over TCP the answer passes through the peer's receive window,
and the peer's kernel decides when to reopen it. The sender can set
nothing that changes that. Over a Unix stream socket there is no window:
the measured wait for room is the sender's own buffer, which the endpoint
sets.

So the change removes the thing the rule could not see through. It does
not move the bound to fit what TCP does on one system.

It also closes the local port. A Unix socket in a directory only the
host's account can enter is reachable by that account alone, and the
host's Tor is that account's child.

---

## 4. The design — PROPOSED

### 4.1 `SH-4` — PROPOSED: the target is a Unix stream socket on Unix systems

On Linux, macOS and FreeBSD, `shekyl-p-serve` listens on a Unix stream
socket and on nothing else. The onion's port line is
`Port=<virtual port>,unix:<path>`.

**The type.** The endpoint publishes a `ServeTarget`, and the bind is
its only constructor. On a Unix system its only form is the socket path
the bind returned. On Windows its only form is the loopback address the
bind returned. A Unix build has no TCP serve target, so the start has
nothing to check and nothing to fall back to.
`HostError::NonLoopbackTarget` (`shekyl-p-host/src/host.rs`) leaves with
that check: the serve path no longer holds an address it could test.

`OnionPort` does not grow a constructor. It stays the renderer inside
`shekyl-tor-control-client`. Its one public constructor, `loopback`,
keeps every TCP onion: the daemon's P2P onion, which this round does not
touch, and the Windows serve target, which stays on TCP loopback
(§4.2).
`DaemonTorPublishError::TargetNotLoopback` stays on
`ControlAsker::add_onion`'s `SocketAddr` argument, which is that TCP
path. A serve target on Unix is a `PortLinePath`. The host builds it
before the bind, passes its path to the bind, and passes the same value
to the supervisor. `shekyl-p-serve` does not depend on the control
client. The host already depends on both, and that is where the two
meet.

**The reachability check carries over.** The persona's check counts
probe arrivals by nonce and not by peer address, and the endpoint reads
only its own local address (`shekyl-p-serve/src/serve.rs:370`), so the
silence wait and the check need no peer address from the socket.

**The path in the port line.** The renderer writes the line unquoted
(`control/onion.rs`, `OnionPort::to_arg`), and `Port=` splits the
virtual port from the target at a comma. `PortLinePath`'s constructor
is the one check. It takes a path only when every byte is one of
`A-Z a-z 0-9 / . _ -`, and only when the byte length fits
`sockaddr_un.sun_path` on the target, the terminating NUL subtracted.
That capacity is 108 on Linux and 104 on macOS and FreeBSD; the
constant sits beside the constructor and the caller does not pass it
in. The allowed set covers `/run/user/<uid>`, the macOS user temporary
directory as measured, and the name (§4.4). A path that fails is the
start failure in §4.6, before anything is bound. Whether the pinned Tor
accepts a quoted target was not tested, and nothing here depends on it.

**The endpoint's handlers.** `read_head` becomes generic over
`AsyncRead`, as `write_bounded` already is over `AsyncWrite`.
`close_gracefully` is written over the connection's type too: the
pre-flight measured that a Unix connection closed without the drain
loses the end of the response behind Tor (§5.3).
`shekyl-p-serve/src/serve.rs` is 1,230 lines. The bind, `ServeTarget`,
and the send buffer set on each accepted socket (§5.2) go in a new
`listen` module beside it. The HTTP exchange stays in `serve.rs`.

**What a requester sees does not change.** The requester's end is a Tor
stream. Which local transport Tor used to reach the endpoint is not
visible on it. §7 names the test that holds this.

### 4.2 `SH-5`, `SH-14` — RULED: Windows

The frame says Windows stays on TCP loopback (§0.2 item 3). Measured on
2026-12-24, TCP loopback on Windows has the fault this round exists to
remove, and has it worse than macOS:

- with the peer reading 5,000 bytes a second for 240 s, the sender was
  given room twice and went 213.8 s without it;
- with the peer taking 150,000 bytes at a time, the sender found no room
  through ten 45 s waits and 1,500,000 bytes read;
- the sender's `SO_SNDBUF` read back as the 65,536 asked, and single
  refills took 2,097,152 and 2,359,296 bytes. So on Windows the size
  asked does not bound what the kernel accepts, and the endpoint's
  accounting bound (§5.3) does not hold there either.

The probe's peer set nothing, as Tor does. The endpoint's own test, whose
requester fixes its receive buffer, passes on Windows in CI. That test
does not stand in for a Tor.

Through Tor the lab peer's figures did not recur (`BA-T66`, 2026-12-28,
[`serve_pace_windows_tcp_sndbuf_20261228.md`](../benchmarks/serve_pace_windows_tcp_sndbuf_20261228.md)).
With the holder's Tor as the peer and the requester's link at 5,000
bytes a second, the largest refill was 65,536 bytes past 65,536, and the
longest wait 23.09 s, where the lab peer saw 2 MB and 213.8 s.

What the measurements show:

- **Keeping TCP loopback on Windows keeps both faults there**: the stall
  rule cuts a slow requester, and any local process can reach the port.
- **Windows has Unix sockets, and the pinned Windows Tor does not use
  them.** Windows has had Unix sockets since 2018, and their room holds
  (below). The pinned Windows Tor, 0.4.9.18, answers `250` with a
  `ServiceID` to `ADD_ONION … Port=80,unix:<path>`, in both path
  spellings, and does not connect to the socket (below).

**RULED (Rick, 2026-12-23, `SH-Q2`):** the pre-flight runs Windows first:
Tor connects to a Unix socket, a fetch arrives through it, room is
bounded by the sender's buffer, and the kernel's accepted bytes stay
bounded on that socket. If all hold, Windows takes §4.1 and the frame's
item 3 is re-ruled. If any fails, the results come back before anything
is chosen.

**The four results** (2026-12-24, one Windows 11 machine, the pinned
`tor.exe`, .NET's Unix-socket endpoint):

| `SH-Q2`'s condition | Result |
| --- | --- |
| Tor connects to a Unix socket | **Fails.** The listener was bound and listening before Tor started and saw no connection. At each rendezvous Tor logged "Saw AF_UNIX virtual port mapping for port 80 which is unsupported on this platform. Ignoring it.", seven times in the ten warnings printed |
| A fetch arrives through it | **Fails.** The descriptor was uploaded; the fetch through the same Tor's SOCKS port ended in SOCKS reply 5, connection refused, through its 240 s of retries |
| Room is bounded by the sender's buffer | **Holds.** With `SO_SNDBUF` 65,536 set on the accepted socket and the peer reading 5,000 bytes a second for 240 s, the sender's longest wait for room was 13.2 s, against 213.8 s over TCP there |
| The kernel's accepted bytes stay bounded | **Holds.** The fill took 131,072 bytes and every later refill exactly 65,536, where TCP's refills reached 2 MB |

So the condition "all hold" is not met, and the results went back to
Rick.

**RULED (Rick, 2026-12-24, `SH-Q2`):**

1. **Windows stays on TCP loopback**, because the Windows Tor ignores
   Unix-socket targets. The frame's item 3 stands.
2. **`SH-14`: on Windows the host serves only its own Tor.** The host
   accepts a connection only when the other end belongs to the managed
   Tor it launched, found by the owning process of the connection's
   other end (`GetExtendedTcpTable`), and closes any other before
   reading. This is verified on Windows before it is relied on. It is
   (Rick, 2026-12-25: closed by the `LocalService` run, below).
3. **`SH-Q1`(b) follows:** on Windows, invariant 4 holds in the form
   "only the owner's Tor is served".
4. **The Unix-side build starts**, the new socket crate and then the
   rest of the pre-flight. It does not wait for Windows.
5. **Requester progress is a new round, PROPOSED, for every platform:**
   the fetch client acknowledges bytes read; the holder never sends more
   than a fixed window past the last acknowledgement, starting at
   512 KiB; the stall rule becomes 30 s with no new acknowledgement; and
   views and challenges acknowledge identically (invariant 7). This
   round's stall rule (`SH-11`) is what the Unix build ships until that
   one is ruled and built.
6. **Windows serving is not held** (Rick, 2026-12-24, on the review of
   requester progress; it amends this item's "held until requester
   progress is built"). It serves over TCP with the same write rule as
   Unix, the 30 s stall rule until `SH-15` replaced it with the pause
   limit and pace line (§5.5), until requester progress is built. That
   round does not
   gate alpha.14, and no Windows limit goes in alpha.14's release notes
   (Rick, 2026-12-26, `REQUESTER_PROGRESS.md` `RQP-Q3`).

Against a lab peer, not Tor, one refill over TCP loopback took 2,097,152
bytes, and a peer reading the socket directly must take that inside the
30 s stall bound: 69,905 bytes a second. That figure does not carry
through Tor. What the stall rule does through Tor is `RQP-Q3`'s reading
and the floor BA-T62 states (`REQUESTER_PROGRESS.md` §6 and §8 item 1).

**`SH-14`, as built** (its own pull request after the cutover's,
§10 item 4):

- The bind mints the record of the one Tor the endpoint serves
  (`shekyl_win_sec::ServedTor`), carried by the endpoint's Windows
  target and empty until a Tor is held in it. The host forwards the
  onion with that record, and the supervisor hands it to every launch.
  The spawn holds the Tor it launched there while it still holds the
  child, so the process ID is that child's; the record then keeps a
  handle to the Tor's process, so the ID is not reused while it is held.
  The process is opened before the record changes: an open that fails
  leaves the record as it was, so a hold still alive keeps its process.
  The hold ends when that Tor is reaped, before its exit is reported,
  and a respawned Tor, with its new ID, is held anew.
- The accept loop admits the connection before it takes a served
  slot, and before anything is read or written. An accepted connection
  is a type nothing can read until it is admitted. The Windows lookup
  holds the record's lock across its table read, so one admission
  finishes before the next begins and the accept loop waits for that
  one read. A connection that fails the check is closed with nothing
  read and nothing written, is not counted, and does not take a slot
  (refused connections stay uncounted: Rick, 2027-01-01).
  A lookup that fails is counted as an accept error, which raises the
  listener's alarm. The send buffer is installed on the accept loop
  after admission, before the connection's task serves.
- A connection is served only when the lookup finds exactly one row
  whose local end is the connection's peer and whose remote end is the
  listener, and that row's process is the held Tor, still running. No
  Tor held, a Tor that has ended, no row, more than one, or any other
  process closes it. The listener binds IPv4 loopback and no other, as
  the run below measured.
- The lookup (`GetExtendedTcpTable`, the connections class) is `unsafe`
  code of the kind rule 145 lists, in `shekyl-win-sec`, the crate that
  carries the Windows account and process calls; `shekyl-p-serve` takes
  it through a Windows-only edge. The table is bytes this process did
  not produce (rule 44): its size is capped at 16 MiB before it sizes a
  buffer, it is read at most four times as it grows, and its entry count
  is checked against its rows before it sizes a loop.
- A test dials the endpoint from its own process, as the Tor would, so
  the test endpoint holds the test's process as the Tor served. The
  check is not switched off for it.
- **Verified on Windows, in part** (2026-12-24,
  [`serve_target_windows_owner_20261224.md`](../benchmarks/serve_target_windows_owner_20261224.md)):
  without elevation, under a user account, the lookup named the other
  end's process at accept 200 times in 200, told a process the listener
  did not launch from the one it did, and showed no row for a client
  whose process was gone. Through the pinned Tor, the connection to a
  TCP onion target was owned by the `tor.exe` the listener launched,
  three times in three. One lookup took 1 ms to 2 ms.
- **Verified under a service account** (2026-12-25, the same record):
  on an estate Windows host, as the built-in `LocalService`, not
  elevated, the lookup gave the same answers, told a process of another
  account from the one the listener launched, and found the pinned Tor's
  connection owned by the `tor.exe` it launched, three times in three.
  The account the staking service runs as on Windows is not named yet;
  `LocalService` is the most restricted of the built-in ones. This run
  closes `SH-14`, and it may be relied on (Rick, 2026-12-25).
- **Build condition** (Rick, 2026-12-25): the staking service's Windows
  install test repeats the check under the service's own account once
  that account is named. The account is not named yet, so that test
  waits for it (`docs/FOLLOWUPS.md`).

What the results fix:

- **The socket is not what is missing on Windows; the pinned Tor's
  connect to it is.** The run shows it for the pinned build, 0.4.9.18 as
  the pinned bundle ships it. Whether any Windows build of Tor connects
  to a Unix socket was not checked.
- **`250` to the port line is not evidence that a Tor reaches the
  target**, on any system. Only a connection arriving at the endpoint
  is. The persona's reachability check (§4.1) is that evidence at run
  time, and the pre-flight's FreeBSD item is a fetch, not a reply.
- **Over TCP loopback a Windows serving host cut a requester reading
  at 5,000 bytes a second** (213.8 s without room against the 30 s stall
  bound, the rule `SH-15` replaced; §5.5 gives the cut times under its
  rule). The frame's item 7 asks for a test on each system that such a
  reader is never cut; over TCP loopback against a peer that sets
  nothing, as Tor sets nothing, that test cannot pass on Windows (§5.4).
  Requester progress is what lets the test be written there; until
  then Windows serves with that limit.

### 4.3 `SH-6` — PROPOSED: where the socket lives, and its length

**The directory is the host account's runtime directory**, the one the
platform gives an account for exactly this, and never a directory under
the host's data home:

| | Run as a person (today's wallet) | A service under its own account (alpha.14) |
| --- | --- | --- |
| Linux | `/run/user/<uid>` | the service's `RuntimeDirectory`, a fixed path under `/run` |
| macOS | `confstr(_CS_DARWIN_USER_TEMP_DIR)` | a fixed path the installer creates |
| FreeBSD | none: the host does not start | a fixed path under `/var/run` that the rc.d script creates |

The first column is `shekyl_os_account::session_dir`, the directory the
owner's RPC socket already uses (`RT-O10`). Where the hosting process
takes an explicit, operator-named socket directory for that socket
(`RPC_CHANNEL.md` §7.1, ruled 2026-10-09, for hosts with no session), the
serve socket goes in the same directory, under the same assertion. That
is the way forward on FreeBSD run as a person and on a host with no
session. The second column's three
paths are the staking service's to name, in `STAKING_SERVICE.md`, as the
daemon's are named in `shekyl-rpc-rendezvous/src/place.rs`; they are not
the daemon's directories, because the service's account is not the
daemon's (STS-Q5).

**The host asserts the directory and does not adopt it:** owned by the
host's account, mode 0700, checked through the held descriptor before
the bind, by the existing `account_alone`. A directory that fails is a
start failure that says which condition failed (§4.6).

**Tests bind the same way.** The endpoint's bind takes the directory as
a value that has passed the assertion, and nothing reads it from the
environment. A test makes its own directory with the account crate's
existing test fixture and binds there. Each test has its own directory,
so two tests that serve the same fixture persona do not meet at one
name.

**Why not the data home.** An operator chooses where data lives, and a
socket path has a hard length: 104 bytes on macOS and FreeBSD and 108 on
Linux, the terminator included. A hashed name shortens the name and does
nothing for the directory. The measurement met this limit on its first
macOS attempt. The runtime directory is short on every system and is not
the operator's to move.

**The bound.** The socket's file name is 42 bytes (§4.4). With the
separator:

| Directory | Its length | The path | Limit, less the terminator |
| --- | --- | --- | --- |
| Linux, `/run/user/4294967295` | 20 | 63 | 107 |
| macOS, the user temporary directory, as measured | 48 | 91 | 103 |
| The staking service's directories, `STAKING_SERVICE.md` §3 | 26 at most | 69 at most | 103 |

The fixed service directories are constants, and a constant assertion
beside them holds each to the limit, so a directory that is too long
does not compile. The two per-user directories and an operator-named one
are known only at run time; the host measures the path before the bind
and a path past the limit is its own start failure, never a truncated
bind.

**Characters.** The port line carries the path unquoted (§4.1). The
fixed service directories hold only the bytes §4.1 allows, by the same
constant assertion; the daemon's macOS service directory has a space in
it and is not a pattern to follow here. A per-user or operator-named
directory that holds any other byte, a comma or a space among them, is
its own start failure (§4.6).

### 4.4 `SH-7` — PROPOSED: the socket's name

`shekyl-serve-<24 hexadecimal digits>.sock`, where the digits are the
first 12 bytes of the persona's onion address (the 32-byte v3 public
key) framed under the network's name: `frame(shekyl/serve-socket-name-v1,
name_id, [onion key])`, a `NameDomain` of one field (`NI-R15`, `NI-R17`;
Rick, 2026-12-29). The host carries the network's `NameId` to the
derivation, never a 16-byte array.

- **A derived name and not a readable one**, as `RT-O10` rules for the
  rendezvous: nothing a person typed becomes a path component, and the
  length is fixed, which is what makes §4.3's bound a constant.
- **Its own domain row and known-answer test**, in
  `CRYPTO_DOMAIN_REGISTRY.tsv`, and not `RT-O10`'s function. That
  function hashes an instance name and answers "where does a client find
  this daemon". This name answers nothing for a client: nobody looks the
  socket up. Sharing the customization would make one name mean two
  things.
- **The persona's onion address as the input**, so that the name is the
  same at every start. That is what lets a start recognise its own stale
  file (§4.5), and what makes two hosts started for one persona under one
  account meet at one path, where the second is refused. The onion
  address is public once published. The name is visible only inside a
  directory the host's account alone can read.
- **The network's name, not its genesis-derived id** (Rick, 2026-12-29).
  A persona's onion outlives a change of genesis: the key is derived
  before any genesis (`NI-R15`). So two hosts for one persona, on two
  chains with the same network name, must meet at one path, and the
  second is refused, as two hosts on one chain are. Under the id they
  would bind two names and both serve one onion.

**RULED (Rick, 2026-12-23, `SH-Q3`):** accepted as proposed, on one
condition: the derived name exists only inside a directory the host has
verified is owner-only and unlistable by others, and the host refuses to
bind anywhere else. So the assertion of §4.3 is not a check beside the
bind: the bind takes the verified directory as its argument and has no
form that takes a bare path.

### 4.5 `SH-8` — PROPOSED: a stale socket, and a live one

At start, at the socket's own path and nowhere else, by the existing
`may_replace_socket` rule:

- nothing there: bind;
- a socket this account owns that refuses a connection: it is stale;
  remove it through the directory's descriptor and bind;
- a socket that accepts a connection: another host is serving this
  persona under this account. The start fails and says so
  (`STAKING_SERVICE.md` §4.8, two services with the same persona);
- anything else at the path (a regular file, a link, another account's
  object): the start fails and names what it found. It is not removed.

The host removes its socket when it stops, and only the socket its own
bind made. The bind records the file's device and inode and keeps the
directory open. The stop takes the directory's lock, as a start does,
and removes the name through that descriptor only while it is still
that file (`shekyl_owner_socket::BoundSocket`; Rick, 2026-12-28).
It removes before its listener closes: an open listener keeps the
inode, so no socket bound since can have the same device and inode.
Suppose the first host's socket is removed under it, and a second host
binds the same name. When the first host stops, the second's socket
stays. The host never lists the directory and never removes a name it
did not derive: the directory is shared with the account's other
sockets.

### 4.6 `SH-9` — PROPOSED: no fallback, and each failure keeps its layer

A persona whose socket cannot be made does not start. There is no TCP
attempt after a failed socket and no second directory tried.

The start does not mint a second refusal enum. Each layer already has
one, and the host carries that one:

| When | The type the host carries | What the operator is told |
| --- | --- | --- |
| The account has no runtime directory (FreeBSD run as a person; Linux with no session) | one new `HostError` variant. Nothing has been built yet, so no existing refusal names it | that there is none, and the ways forward the platform has, as `RT-O10` words them |
| The path does not fit the port line: too long for `sun_path`, or a byte outside §4.1's set | `PortLinePath`'s constructor error, one `HostError` variant. Length and character are the same decision | the constructor's reason: the limit, or the characters a port line carries. Neither the path's length nor the failing byte or its place (Rick, 2026-12-28) |
| The directory is not this account's alone; a live socket answers; something else is at the path; the bind or the mode change failed | one `HostError` variant carrying the socket crate's `OwnerSocketRefusal` (`Directory`, `Path(SocketRefusal)`, `Socket`). Those arms already exist and move with the helpers (§4.8) | the refusal's kind, never its text: an I/O error by its kind alone, and the free text of an unknown or unremoved socket dropped, because that text can hold the directory |
| Tor refuses the port line | `DaemonTorPublishError`, which the supervisor already says on a failed `ADD_ONION` (`Said::NotPublished`). The socket is up; this is not a bind failure and not a `HostError` | Tor's status, as a publish failure |

Whether any start failure reaches a wallet code, and under which
number, is settled in the build's pre-flight against the wallet
contract as it then stands. A code reads the variant above, or the
`OwnerSocketRefusal` arm inside it. It does not grow a parallel list.

**The alarm (ruled 2026-12-28).** A refused socket raises
`serve-socket-refused {cause}` on the board's `serve-socket` row. The
cause is one keyword, read from the variant above
(`HostError::socket_fault`): `session-missing`, `path-long`,
`path-byte`, `exposed`, `held-elsewhere`, `path-taken`, `unusable` or
`internal`. The alarm carries the keyword alone, and no log line names
the path, the socket or the directory (hard invariant 5). The row is
owned by what starts the serving task, not by the task. The starter
makes the report (`serve_socket::StartReport`) and hands it to the
task, which says on it whether the host made its socket. A refused
start raises the row. Only a later start that succeeds clears it, or
the wallet opened again with a fresh board; the task ending does not.
The staking service owns the row the same way: it starts the host, so
it makes the report. A Tor that refuses the port line is not this
alarm (the last row above).

### 4.7 `SH-10` — PROPOSED: only the host's own Tor, and how it gets in

**Access.** The host's Tor is its child and runs as the host's account
(§1). A directory of mode 0700 and a socket of mode 0600, both owned by
that account, are all it needs: no group, no access list, no second
account. This is what the measurement ran: Tor as the same account
reached a 0600 socket in a 0700 directory on both systems.

**Only that Tor.** The publish already has one sender. The persona's
`send_add` (`shekyl-tor-supervisor`, `driver/requests.rs`) asks on the
incarnation's `ControlAsker`. The driver holds the target in `forward`.
`Drive` starts with none; `Owner::forward` sets it when the host binds;
every later publish of that driver reads it back. The slot's type is
`Forward`: `Loopback(SocketAddr)` or `Unix(PortLinePath)`. `send_add`
matches it. The loopback arm calls `add_onion` as a TCP onion does
today, and `TargetNotLoopback` stays there. The unix arm is a send on
the same asker, and the line is rendered in the control client from
the path. `OnionPort` never carries that path. It is `Copy`, so a token
checked while building one is gone once the value exists, and the value
has nowhere to remember which actor it belongs to. A dead incarnation
already fails the send: the actor answers `Unanswered::Gone`, and the
new asker reads the same `forward`.

The host keeps the `PortLinePath` for as long as it keeps the socket,
which is what a new driver can be told. A respawn of the Tor the
driver already has does not ask the host again. **A respawn neither
rebinds nor unlinks the socket.** The host owns the socket, not Tor.
What a spawn keeps across a respawn is Tor's directory and its guards
(`RespawnKept`). The socket is not among them. The driver already
holds the path.

`ControlAsker::ask` still takes any `Command`, and `actor` still hands
out the raw actor. That surface is how a refetch is asked, and this
round does not seal it. It also cannot name this socket by itself: no
public `OnionPort` is a Unix path, so a command built from the loopback
constructor cannot carry the serve target. The attached launch, which
only tests construct today, is not given a `forward`. Sealing `ask`
against every `ADD_ONION` is a different change. A proof minted beside
`OnionPort` would not have done it either (§9).

A Tor under another account could not enter the directory, and widening
the directory for it would reopen the local port §0.1 closes.

*Reopening criterion.* A named deployment needs the serving host behind a
Tor it does not launch, and names the account that Tor runs under. The
reopen then has to say how that account reaches the socket and what that
does to invariant 4.

### 4.8 `SH-13` — PROPOSED; its crate RULED: where the socket helpers live

`shekyl-p-serve` needs `bind_owner_only_socket`, `may_replace_socket`
and the socket-mode constant. They are in `shekyl-owner-socket`, a crate
that holds the Unix socket's directory check, stale-socket check and
bind and nothing else, so the serving endpoint takes them without a
network client in its graph.

**RULED (Rick, 2026-12-23, `SH-Q5`; amended 2026-12-25):** a new small
crate for the owner-only socket: the directory check, the stale-socket
check and the bind. `shekyl-rpc-transport`'s copy moves into it.
`shekyl-os-account` stays as ruled, a leaf with no network stack. The
Windows pipe's helpers stay in `shekyl-win-sec`, where the RPC lane's
pipe listener uses them.

It is built: the wallet RPC, the daemon's owner socket and console leg,
and the tunnel bind through `shekyl-owner-socket`, with no change of
behaviour.

The helpers use blocking calls with a bounded probe, as every listener
that uses them today does. The endpoint binds once at start.

---

## 5. The stall rule over the Unix socket — `SH-11`, PROPOSED

### 5.1 The rule is unchanged by the socket

The Unix socket changed no write rule. `WRITE_TIMEOUT` stays 600 s.
`SH-15` replaced the 30 s `WRITE_STALL_TIMEOUT` with the pause limit
and the pace line (§5.5, built 2027-01-01). The
slowest pace this buffer is sized for stays 5,000 bytes a second, a
whole shard in 600 s (§5.2). That pace was measured against a lab peer
reading the socket directly. What the rule serves through Tor is the
floor in `REQUESTER_PROGRESS.md` §8 item 1, and §5.5's cut times.

### 5.2 The send buffer, and the assertion — RULED (`SH-Q4`, amended 2026-12-27)

**Set on each accepted socket.** Over TCP the endpoint sets the size on
the listener and relies on inheritance. Over the Unix socket it sets
`SO_SNDBUF` on every accepted connection, before the first write. That
is what was measured, and it does not rest on whether a Unix listener's
size is inherited on each system.

**A peer that has gone is not a failing listener (Rick, 2026-12-29).** A
socket that will not take or report the size is not served, and the
accept loop counts it as an accept error, which raises
`serve-listener-failing`. macOS refuses `SO_SNDBUF` with `EINVAL` on a
Unix socket whose peer has closed (xnu's `sosetoptlock`), so a requester
that opens a connection and drops it before the accept would raise the
alarm. `EffectiveSendBuffer::apply` reads such a refusal as
`InstalledSendBufferError::PeerGone`: the call failed and a `poll` that
does not wait reports `POLLHUP`. The accept loop drops that connection
without counting it. A live socket that refuses the call, or reports
another size, is counted as before. On Linux and FreeBSD the call
succeeds on such a socket, and `POLLHUP` is set only once the peer has
closed both ways; macOS sets it also for a peer that has only stopped
sending, whose call succeeds (the three probed by hand, 2026-12-29).

**RULED (Rick, 2026-12-23; amended 2026-12-27):** `SEND_BUFFER_BYTES`
becomes the effective buffer, 16,384 bytes, selected by Rick on §10
item 2's buffer run (`BA-T64`); it is 64 KiB until the cutover. The size asked for is
derived for each platform from it: half on Linux, which doubles what is
asked (`socket(7)`, `SO_SNDBUF`). That division is
`EffectiveSendBuffer::apply` in `shekyl-p-serve`
(`send_buffer.rs`, `SEND_BUFFER_KERNEL_SCALE`): the effective size
divided by the kernel's scale, passed to `SO_SNDBUF`, and the only
place that ask is made. The cutover calls `apply`. It does not take
the ask back as a size it could pass itself. Until that commit the TCP
listener calls `install_listener_send_buffer`, which passes
`SEND_BUFFER_BYTES` through unchanged, so the assertion in the tree
today multiplies by `SEND_BUFFER_KERNEL_SCALE` (131,072 on Linux,
against 150,000). The cutover's assertion is on the effective size:
`SEND_BUFFER_BYTES ≤ pace × WRITE_STALL_TIMEOUT`, 16,384 against
150,000; `SH-15` made it `pace × PAUSE_LIMIT`, 16,384 against 600,000.
The assertion's message and the "slowest pace this
buffer is sized for" wording follow the selected size (§10 item 3). A
test reads `SO_SNDBUF` back after binding and fails above
`SEND_BUFFER_BYTES`.

**What the buffer bounds.** Against a lab peer, not Tor: over the Unix
socket the sender waits for room no longer than its own buffer takes to
be read, 65,536 bytes at 5,000 a second, about 13 s, on every system.
Measured at that effective size: 11.9 s on macOS and 13.2 s on Windows.
Linux was measured at 131,072, 26.2 s, before this ruling; the build's
test is what holds it at the new size. Through Tor the peer is the
holder's own Tor, and it does not read like that peer (BA-T61's
diagnostic fetch, `REQUESTER_PROGRESS.md` §8 item 1). The cutover's
pre-flight repeated that fetch over the Unix socket (§10 item 2,
`BA-T63`). On Linux the holder heard of room only once its Tor had read
nearly a whole 65,536-byte piece: a stream skb holds at most half the
send buffer less 64 bytes, room is reported only when a quarter of the
buffer or less is still charged, and an skb's charge is freed only when
it is read whole (net/unix/af_unix.c). Through Tor that took up to
28.9 s at 7,000 bytes a second of link, and reached 30 s at 5,000.

**The comment's limits are restated.** "What it does not bound" in
`SEND_BUFFER_BYTES`'s comment (the peer's receive buffer) no longer
applies where the target is a Unix socket and is deleted there.

### 5.3 The endpoint's other claims that named TCP

- **No signature for a requester that has gone.** The endpoint's
  accounting bound is `accepted ≤ read by the requester + its receive
  buffer + this end's send buffer`. Over the Unix socket the middle term
  is gone on the measured systems: the sender was refilled by exactly its
  own buffer, 131,072 and 65,536. The bound tightens; the tests that pin
  it are restated with two terms on Unix.
- **`close_gracefully`'s drain is owed on the Unix path too.** It
  exists because a TCP socket dropped with unread bytes sends a reset
  that discards the response still queued. Measured on Linux
  ([`serve_target_close_20261224.md`](../benchmarks/serve_target_close_20261224.md)):
  a Unix stream socket closed with unread bytes delivers every byte to
  its far end and then a reset, and the far end is Tor, which drops what
  it has not yet sent on when its read fails. Through the pinned Tor the
  requester lost the end of the response in 10 requests of 10 for a
  1,120-byte body and in 5 of 10 for 1 MiB. Shutting the write half down
  and dropping, which this section proposed for the Unix connection
  until the measurement, loses it the same way (10 of 10 and 7 of 10).
  With the drain every body was whole, 10 of 10 in each case. So
  `close_gracefully` is written over the connection's type and runs on
  both. A requester that sends nothing after its request, as the fetch
  client does, lost nothing under any close. On macOS, through the
  pinned Tor, and on FreeBSD with the two ends alone and through its
  packaged Tor, the far end of such a close reads to a plain end and
  nothing was lost: the loss is Linux's, and one endpoint serves all
  three, so it drains on all.
- **"Closed with no HTTP bytes."** An incomplete head and an arrival
  over capacity are closed with nothing written. Unchanged: it is the
  endpoint's own behaviour and uses no TCP call.

### 5.4 The tests

- **A reader that takes one pause limit at a time, on each system.**
  Today's test
  (`a_requester_that_reads_one_pause_limit_at_a_time_is_served_whole`)
  keeps the shape of the slowest-pace test, which was its name until
  `SH-15`: no clock, a requester that takes one bound's bytes at a time
  through the whole body, and the endpoint seen to read after each. It
  is served whole. On Unix it connects through the Unix socket and sets
  nothing on the requester's end, because there is nothing there to set.
  Its red edits fail it (run 2027-01-01): the response stopped after the
  head reads no bound, and the connection dropped mid-body reads short.
  Rick ruled it deleted on the reading that no edit failed it, then kept
  it once the red edits were shown to fail it (2027-01-01).
- **The send buffer.** The red edit that test had under the 30 s stall
  bound, dropping the per-connection send buffer, passes under the pause
  limit: the slowest pace reads 600,000 bytes in the limit, and the
  kernel's own buffer reports room well inside that (run 2027-01-01). On
  Unix the buffer is held by its assertion beside `SEND_BUFFER_BYTES` and
  by `an_accepted_unix_connection_reports_the_ruled_send_buffer`, which
  reads it back from an accepted socket. **On Windows nothing holds it**:
  the target is TCP loopback, and the kernel accepts far past the size
  asked (`BA-T66`, §5.5 "The lead"), so no size the endpoint sets is what
  bounds the bytes accepted ahead of the requester there.
- **Where `shekyl-p-serve`'s tests run.** Linux runs them in CI. CI's
  Windows job runs none of them; `SH-15`'s pull request ran them by hand
  on the estate's Windows host and recorded the run in the pull request.
  No CI job runs tests on a Mac. The round proposes that the
  macOS run of `shekyl-p-serve`'s tests is made on the estate's Mac, by
  hand, for the build's pull request and for every later change to the
  endpoint's write path, and recorded in the pull request, until a Mac
  test lane exists. FreeBSD the same, on the estate's FreeBSD host.
- **The local port is closed.** On Unix, a test binds the endpoint and
  finds no TCP listener of this process; and a connection to the socket
  from a second account is refused by the directory (run where the test
  host has a second account; elsewhere the directory's mode is asserted).
- **Through a real Tor.** A live test publishes the host's onion over
  the Unix target on Linux and macOS and fetches a shard through it:
  `a_persona_and_a_daemon_each_keep_their_own_tor`, on `tor-pin-verify`'s
  Unix entries. A reader on a Tor of its own reads the persona's shard
  through the onion once the onion is confirmed. After the persona's Tor
  is killed and its next Tor confirms the onion, a reader on a new Tor
  reads it again. A reader that read the onion before the restart is
  refused by the old introduction points until it fetches the descriptor
  again; on a build VM its dial took from 6.5 s to over three minutes. That is
  the Tor client's, whatever the target. Each reader is the daemon's fetch
  client. It checks the head, every body byte against the shard's rows,
  and the envelope's countersignature under the persona's receipt key:
  the checks it makes of any response, the Windows build's over TCP
  among them. The envelope is not compared byte for byte, because no two
  responses carry the same one. Its signature is randomized, and it signs
  each request's fresh nonce.
- **The start failures.** One test for each row of §4.6's table.

### 5.5 `SH-15` — RULED (Rick, 2026-12-28), built 2027-01-01: the holder cuts a requester that is not progressing

Rick proposed this rule on 2026-12-27, on `BA-T64`'s result, and ruled
it on 2026-12-28, on `BA-T65`'s figures: `P` = 120 s, `A` = 120 s, and
the fetch client's `body_stall` = `P`. The 30 s
stall bound reads the kernel's report of room, and through Tor that
report follows the holder's Tor and its circuit, not only the requester.

**As built** (2027-01-01, `shekyl-p-serve`'s `serve.rs` and its `pace.rs`):

- `PAUSE_LIMIT` is `P` and `START_ALLOWANCE` is `A`; `WRITE_STALL_TIMEOUT`
  and `StallBound` are deleted. Two compile-time assertions hold
  `A` ≥ `P` and `A` < `WRITE_TIMEOUT`.
- Each write of the response waits until the earlier of its start plus
  `P` and the instant the line reaches the bytes accepted so far. A
  write that is still waiting then ends the connection: a **slow** cut
  when the line came first, a **pause** cut otherwise, a tie included.
  The line is counted from the response's first write, over every byte
  of the response, and never cuts at or after 600 s, where the
  whole-response bound ends it.
- The endpoint counts the two apart (`pause_cut_count`,
  `slow_cut_count`), and the staking read's `serving_cuts` carries
  `pause`, `slow` and `overrun`; the `stall` key is gone with no alias
  (`wallet_rpc.yaml` 0.70.0). Neither raises an alarm.
- The fetch client's `Timeouts::DEFAULT.body_stall` is 120 s, and
  `shekyl-p-fetch`'s `against_serve.rs` holds it equal to
  `PAUSE_LIMIT`. The chain forge's loopback producer keeps its own 30 s
  gap: it reads a loopback rig, not a holder.
- The send buffer's assertion is `SEND_BUFFER_BYTES ≤ 5,000 ×
  PAUSE_LIMIT`, 16,384 against 600,000.
- The tests (`serve_pace_tests.rs`, on a paused clock): a requester
  that stops reading is cut at `P`; one reading 3,000 bytes a second is
  cut where the line reaches it; a pause of 119 s inside the allowance,
  and two such pauses with bytes between them, are served whole; and a
  requester reading exactly 5,000 bytes a second, the line's edge, is
  ended by the whole-response bound. Read in one-second bursts, that
  same requester is cut slow at about 597 s: at 5,000 bytes a second it
  sits on the line, and which bound ends it depends on where the line
  falls between its reads. Either way it never finishes.
- A late poll is not a cut (Rick, 2027-01-01; `pace_tests.rs`, which
  drives `write_bounded` by hand on a paused clock). A write polled
  after its deadline has passed, once past the pause deadline and once
  past the line's, finds the socket writable, writes, and counts
  nothing: the write is polled before the deadline. The tests fail when
  the deadline is polled first, and the pause test fails when one
  deadline is armed for the whole response instead of for each write.
- The probe's requester has a stopped-reader mode for the acceptance
  run (`SERVE_PACE_STOP_AFTER`, §10 item 5): it reads a set number of
  response bytes, then reads nothing and keeps the connection open for
  at least 300 s.

**What the stall bound does today** (Rick, 2026-12-27):

- **A dead requester already closes the socket.** When a requester's
  circuit is torn down, the holder's Tor closes the stream, and the
  holder's next write fails. In `BA-T64` one requester's Tor closed its
  stream when the circuit was destroyed, and the holder's connection
  ended in the same second (16,384 at 5,000 bytes a second, ns6). A
  requester that falls silent and leaves its circuit up was not
  measured.
- **A requester reading just above 5,000 bytes a second holds a slot
  for 600 s**, with the stall bound or without it. In `BA-T64` every
  counted fetch at 5,000 bytes a second of link held its slot to the
  600 s rule at 16,384, with no stall cut.
- **The bound cuts honest circuits that pause.** In `BA-T64` at 7,000
  bytes a second the 32,768 holder cut three of twelve fetches, each an
  honest requester on a circuit that paused; in one of them the
  requester went on receiving after the cut. In `BA-T63` the TCP
  control cut five of twelve.

**The rule.** Two parts, both on the bytes the holder's socket has
accepted for the response, counted from the response's first write:

1. **Pace.** The response stays ahead of a line that reaches the whole
   shard at 600 s, after a fixed start allowance `A`: at `t` seconds,
   at least `S × (t − A) / (600 − A)` bytes accepted, where `S` is the
   shard's 3,000,000 bytes. A response that falls behind the line ends.
   A requester taking `r` bytes a second from the start, below the
   line's pace, is cut at `t = A × S / (S − r × (600 − A))`.
   **RULED: `A` = `P` = 120 s.** A fetch at 3,000 bytes a second is
   then cut at 230.8 s and one at 4,000 at 333.3 s; one at 5,000 reaches
   the line at 600 s, where the whole-response rule ends it. These are
   the ideal times, with no lead; "The lead" below gives the measured
   ones.
2. **Pause.** No bytes accepted for `P` seconds ends the connection.
   `P` replaces the 30 s stall bound. It is derived, not picked: the
   longest pause of an honest fetch that finished, plus a stated
   margin, measured by `BA-T65` (§10 item 2). **RULED: `P` = 120 s,**
   the longest pause `BA-T65` measured, 81.57 s, plus a margin of
   38.43 s, about half as long again. The margin is wide because the
   longest pause is one event, seen by two of 52 fetches at the same
   second, and the tail beyond it is not measured.

**Assumption (Rick, 2026-12-28):** `P` is 120 s on `BA-T65`'s 52
fetches. Its probe is the alpha.14 testnet's cut counters, which count
pause cuts and pace cuts apart (§10 item 5). It stays an Assumption
until the testnet's pause counts are in (Rick, 2027-01-01). The
acceptance run (`BA-T68`) is no evidence on it: no honest fetch there
was cut for a pause, and its one slow cut at 7,000 waited at most 9.2 s
for room.

**What `BA-T65` measured** (2026-12-28,
[`serve_pace_pause_20261228.md`](../benchmarks/serve_pace_pause_20261228.md)):
52 fetches on the Unix socket at 16,384, 26 at 7,000 and 26 at 10,000
bytes a second of link through a queue that drops, every one whole. 46
paused no more than 8.32 s. Four at 7,000 paused 14 to 27 s. The two
longest, 81.57 s and 78.85 s, began in the same second on two circuits
while the test links sat idle and the other open circuits kept writing:
a pause in the Tor network, not in the link. Every fetch stayed ahead of
the line with no allowance, and replayed at `A` = `P` = 82, 90 and
120 s, nothing is cut.

**Why `A` is at least `P`.** A pause in a fetch's first seconds, before
it has bytes ahead of the line, ends it under the pace part unless the
allowance covers it. With `A` ≥ `P`, a fetch with one pause of at most
`A` stays ahead of the line if it would be whole by 600 s,
pause included. A larger `A` only lets a slow reader keep its slot
longer.

**What it costs in held slots** (`MAX_INFLIGHT`, 64 at once):

| Requester | Today | With `SH-15` |
| --- | --- | --- |
| Its circuit torn down | until its Tor closes the stream | the same |
| Stops reading, circuit up | the time to fill the socket, then 30 s | `P` (120 s) at most, less when the line reaches its accepted bytes first |
| Reads below the line's pace, never 30 s without room | 600 s (`BA-T64` at 5,000) | cut when it falls behind the line: with no lead at 230.8 s for 3,000 bytes a second and 333.3 s for 4,000; through Tor at 5,000 bytes a second of link on the Unix socket at 16,384, 366.4 to 463.4 s (replayed, "The lead"); on Windows over TCP the lead carries it past the line (below) |
| Reads just above 5,000 bytes a second | 600 s | 600 s |

**What follows from it.**

- **The fetch client's own bound.** The client gave up on a holder
  that sent nothing for 30 s (`Timeouts::body_stall`, which mirrored
  `WRITE_STALL_TIMEOUT`). If `P` is longer, that bound has to move with
  it, or the client cuts the pauses the holder now allows. `BA-T65`
  ran its requesters with that bound raised to the whole body's, so
  a pause is seen whole on both ends. Its clients' longest gaps were
  63.5 s and 36.9 s, on the two fetches of the long event, so the 30 s
  bound would have cut both whole fetches. The client's gap is its own
  figure: Tor buffers a circuit, and two fetches waited 24 to 25 s at
  the client while the holder's socket never waited 6 s. **RULED (Rick,
  2026-12-28): the client's `body_stall` is `P`,** above every client
  gap measured, and one test ties the two, where "mirrors" was a
  comment (§10 item 5). Built.
- **A longer bound than 30 s.** §9 rejects a longer stall bound,
  because it fits a timer to one system's window policy and lengthens
  what a silent connection costs. `P` is not fitted to a window policy:
  it comes from pauses measured through Tor on the transport the
  cutover serves over. At 120 s, a silent connection
  costs up to 120 s where it cost 30 s, unless the line ends it
  first.
- **Requester progress.** `REQUESTER_PROGRESS.md` would have the
  requester acknowledge what it reads, and its stall rule (`RQP-4`)
  reads acknowledgements where this rule reads accepted bytes. This
  rule needs no change on the wire and does not wait for that round.
- **The lead, on both transports.** Both parts read bytes accepted,
  and on both transports the bytes accepted run ahead of what the
  requester has read: the holder's Tor reads ahead of its circuit, and
  over TCP the kernel accepts far past the size asked. `SH-15` was
  replayed over every write of `BA-T64` and `BA-T66`
  ([`serve_pace_sh15_replay_20270101.md`](../benchmarks/serve_pace_sh15_replay_20270101.md)).
  A link's rate includes Tor's cells: at 5,000 bytes a second of link,
  `BA-T64`'s requesters read 3,685 to 4,382 bytes a second of response.
  - **Unix socket, 16,384.** When the 600 s bound ended `BA-T64`'s
    fetches at 5,000, 107,332 to 182,636 bytes had been accepted and
    not read. Replayed, `SH-15` cuts all eleven slow at 366.4 to
    463.4 s (median 426.7 s), where the 30 s rule held each slot to
    600 s; at 32,768, ten at 376.9 to 471.3 s. At 7,000 every fetch the
    30 s rule left whole is whole, at 458.2 to 491.4 s.
  - **Windows over TCP, 16,384.** 315,153 to 347,025 bytes were written
    and not delivered when the client's 600 s bound ended each
    `BA-T66` fetch at 5,000, and up to 502,964 at 65,536: about 65 to
    105 s of that link. With that lead the holder's bytes accepted reach
    the whole response before the line does: replayed, all twelve at
    16,384 are whole at the holder at 573.4 to 586.3 s, and no requester
    finished. At 65,536, ten are whole at the holder and two are cut
    slow, at 539.4 and 560.4 s. At 7,000 and unshaped every fetch is
    whole.
  - So on Windows the pace line reads a requester as further along than
    it is, and a requester at 5,000 bytes a second of link keeps its
    slot and is counted served without finishing; on the Unix socket
    the same requester is cut slow about three minutes earlier than the
    30 s rule let it run. No replayed connection met a pause cut.
  - **A stopped reader, unshaped, on both transports** (`BA-T68`,
    [`serve_sh15_acceptance_20270101.md`](../benchmarks/serve_sh15_acceptance_20270101.md)).
    When the requester had read 262,144 bytes and stopped, the holder
    had handed off 2.44 to 2.95 MB of the 3,002,943-byte response before
    its pause cut: 2,441,172 to 2,801,364 bytes on the Unix socket and
    2,818,132 to 2,949,204 over TCP on Windows, the last 53,739 bytes
    short of the whole. So `served_count` can count a shard whose
    requester read only part of it, and the lead is far larger than
    `BA-T66`'s figure at 5,000 bytes a second. Where those bytes sat,
    in which Tor or which buffer, was not measured.

**What a holder's count of whole responses reaches** (Rick,
2026-12-28: confirm that no credit or record a holder earns reads it).
Read from the code at `dev` `0bca891232`, and again at `fe1c2ba735`
for `SH-15`. The count is
`ServeCounterReader::served_count`, moved by `record_served` once the
receipt envelope is written: bytes accepted, which on Windows are not
bytes delivered (the bullet above). It is held in memory for the
session and is not persisted. Outside tests and benches its one reader
is the serving task's health probe, through `ServeCounters::read`,
where `serve_health::apply` names it as not a cause and raises nothing
on it. The wire's `serving_cuts` carries the three cut totals and not
this count. No credit reads it. A holder's credit for an epoch is its
settlement rows whose outcome is Served (`Transition::gather`, in
`shekyl-chain-rules`' `archival/close.rs`), and a row counts the
passes admitted from witness bundles (`settle_pair`). Each pass
carries the holder's receipt, a signature over the delivery digest,
which `verify_bundle` checks (`verify_receipt_transcript`). The holder writes that signature after
the last body byte, so a requester holds it only once it has read the
whole body, and a response the holder counts whole and the requester
never finished files no pass. The daemon's `served_count` in
`shard_coverage` is that chain figure (`r_market`), not the holder's
count. One plan reads the holder's count: `ARCHIVAL_BOND_SIZING.md`'s
prediction for the alpha.14 market test, which estimates organic
fetches from its increase. It is a measurement, not a credit or a
record, and it includes responses no requester finished, on both
transports: with a stopped reader the holder had handed off up to
2.95 MB of a 3 MB response (`BA-T68`, "The lead" above).

---

## 6. The hard invariants as one list — `SH-12`, RULED and recorded

**RULED (Rick, 2026-12-23, `SH-Q1`(a)):** the list's source is the SP-T3
spike brief's hard invariants (August 2026, eight entries), recorded
under their original numbers; 1, 6 and 8 are RETIRED.

The list is
[`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md)
§9.6.1, added in this pull request, and the five code comments that say
"hard invariant N" cite it. Invariant 4 reads "only the owner can reach
the serve target"; the comments at its sites say what that means for
the TCP target the code still has.

**Invariant 2 was checked against the service keystore, as ruled, and
Rick worded it for both hosts (2026-12-24).** The wallet derives the
onion key from its seed; the staking service has no seed and keeps the
key only in its encrypted keystore. In both the key goes to Tor in the
`ADD_ONION` line and is written nowhere else. §9.6.1 has the wording and
the two conditions the service's keystore slice carries. Neither bears
on this round's design.

---

## 7. Who is attacking, and what they get

| Attacker | Before | After |
| --- | --- | --- |
| **A process under another account on the host** | connects to the loopback port, fetches a shard, learns a persona runs here and what it holds | cannot enter the directory. On Windows: connects, and is closed before anything is read, because it is not the host's Tor (`SH-14`, §4.2) |
| **The same, placing an object at the socket's path first** | not applicable | cannot write in the directory; the host asserts that before it binds |
| **A process under the host's own account** | everything the account has | the same. Not defended: the account is the custody boundary |
| **Someone who can choose the host's data directory** | nothing | nothing: the socket is not under it (§4.3) |
| **A stale-file removal turned on another file** | not applicable | the host removes one derived name, only when it is a socket this account owns that refuses a connection, through the held directory |
| **A requester through the onion** | sees the endpoint's responses | sees the same bytes; the local transport is not visible to it (§5.4, "through a real Tor") |
| **A requester reading at 5,000 bytes a second** | cut on macOS and on Windows; cut on Linux if the Tor's buffer has grown | at the pace line's edge under `SH-15` (§5.5): through Tor at 5,000 bytes a second of link, replayed Unix fetches are cut slow at 366 to 463 s, and a Windows holder counts the response whole at 573 to 586 s while no requester finishes; requester progress (§4.2) is what would serve it |

---

## 8. Questions, and their rulings

All ruled by Rick on 2026-12-23, on the pull request.

- **`SH-Q1`(a) — RULED — the invariants list.** The SP-T3 spike brief's
  eight, under their original numbers, 1, 6 and 8 RETIRED, in
  `ARCHIVAL_CHALLENGE_MECHANISM.md` §9.6; code comments cite it (§6).
- **`SH-Q1`(b) — RULED (Rick, 2026-12-24) — invariant 4 on Windows.** On
  Windows, invariant 4 holds in the form "only the owner's Tor is
  served" (`SH-14`, §4.2).
- **`SH-Q2` — RULED (Rick, 2026-12-24) — Windows.** The pre-flight ran
  Windows first, four measurements: the room and the bounded accepted
  bytes hold; Tor's connect and the fetch fail, because the pinned
  Windows Tor ignores a Unix-socket port mapping. On those results:
  Windows stays on TCP loopback; its host serves only the Tor it
  launched (`SH-14`); Windows serving is not held, and slow requesters
  can be cut there until requester progress, a round of its own, is
  built (Rick, 2026-12-24, amending "held"); and the Unix-side build
  starts without waiting for Windows (§4.2).
- **`SH-Q3` — RULED — what the socket's name hashes.** As proposed, on
  the condition that the name exists only in a directory the host has
  verified owner-only and unlistable by others, with no bind anywhere
  else (§4.4).
- **`SH-Q4` — RULED, amended 2026-12-27 — the buffer.**
  `SEND_BUFFER_BYTES` is the effective buffer, 16,384 bytes, selected
  by Rick on `BA-T64`'s result (64 KiB until the cutover); the ask is
  derived per platform;
  the assertion is on the effective size; a test reads it back (§5.2).
- **`SH-Q5` — RULED, amended 2026-12-25 — where the socket helpers
  live.** A new small crate for the owner-only socket; the pipe's
  helpers stay in `shekyl-win-sec`; `shekyl-os-account` stays as ruled
  (§4.8).

---

## 9. Considered and not proposed

| Alternative | Status | Why not | Reopens when |
| --- | --- | --- | --- |
| A longer stall bound | REJECTED | it fits a timer to one system's window policy, and it lengthens what a silent connection costs on every system | never on this ground; the bound's own reasons are the endpoint's |
| A stall bound for each operating system | REJECTED | the same, and one rule becomes three | the same |
| Setting the peer's receive buffer | REJECTED | the peer is Tor, whose sockets are its own; and no setting held on macOS when measured | a system is shown to hold a set size across a connect, and Tor sets one |
| TCP as a fallback when the socket cannot be made | REJECTED (ruled, §0.2 item 4) | a host that silently serves over the faulty and open transport is worse than one that says why it did not start | not reopened by this round |
| A Tor the host did not launch | REJECTED (ruled, §0.2 item 9) | §4.7 | §4.7's criterion |
| The socket under the data home | REJECTED | §4.3: the path's length is then the operator's | a system's socket path limit is lifted on every supported system |
| An incarnation proof on `OnionPort`'s constructor | REJECTED | a `Copy` line has nowhere to keep the token, and the incarnation is already the asker `send_add` holds (§4.7) | a production caller other than that asker can ask `ADD_ONION` for this socket |

---

## 10. The build, in order — the Unix side AUTHORIZED (Rick, 2026-12-24)

1. The new crate for the owner-only socket, and the helpers' move into
   it (§4.8). No behaviour changes. Built.
2. The build's pre-flight (rule 126), each item run and recorded before
   the first production commit:
   - **Windows, first** (`SH-Q2`): the pinned Tor connects to a Unix
     socket; a fetch arrives through it; room is bounded by the sender's
     buffer; the kernel's accepted bytes stay bounded on that socket.
     Run 2026-12-24: the two on room hold and the two on Tor fail, and
     Rick ruled on them (§4.2);
   - Windows, `SH-14`: the owning process of a loopback connection's
     other end, read at accept without elevation. Run 2026-12-24 under a
     user account, and it holds. The service account's run (Rick,
     2026-12-25) ran the same day under `LocalService` on an estate
     Windows host, and it holds; it closes `SH-14` (§4.2);
   - FreeBSD: the room probe over a Unix socket, and a Tor carrying a
     fetch to a Unix-socket target. The room probe ran 2026-12-24 and
     holds (§2). FreeBSD's Tor is the one its operator installs from
     FreeBSD's packages, run as a managed Tor
     (`TOR_BUNDLE_DISTRIBUTION.md` `TB-14`; no source build, Rick,
     2026-12-25), so the Tor half runs with that package's tor, and
     `SH-10` holds on FreeBSD as elsewhere: the supervisor launches it.
     The Tor half ran 2026-12-25 with the package's tor 0.4.9.13, and
     it holds: the tor connects to the Unix-socket target and carries
     the fetch
     ([`serve_target_freebsd_tor_20261225.md`](../benchmarks/serve_target_freebsd_tor_20261225.md)).
     The supervisor's launch of it is `TB-14`'s test;
   - what a Unix socket's peer sees on a close with unread bytes, on
     Linux, macOS and FreeBSD (§5.3). Run 2026-12-24 on Linux and macOS
     through the pinned Tor, and on FreeBSD with the two ends alone; the
     drain is owed on the Unix path, for Linux;
   - the wallet-contract codes for §4.6. Read 2026-12-24: no start
     failure has a wallet code. The wallet's serving task turns a
     refused bind into the operator alarm for a failing serve-set
     refresh, which a socket's failures are not: they are the operator's
     to fix (a directory that is not the account's alone, a live socket,
     a path too long). The cutover gives the serve target's start its
     own alarm, carrying the variant of §4.6, as a Tor instance that
     does not start has one. That is a change to the wallet contract and
     has a GUI half. Built in the cutover: `serve-socket-refused
     {cause}` on the starter's `serve-socket` row, wallet contract
     0.64.0 (§4.6's last paragraph);
   - the service directories named in `STAKING_SERVICE.md` and held to
     §4.3's bound and its characters. Named there in §3, under "Its
     runtime directory" (STS-Q11, Rick, 2026-12-24); read 2026-12-24:
     all three hold only the bytes §4.1 allows and the longest path is
     69 bytes. The constant assertion lands with the constants;
   - BA-T61's diagnostic repeated over the Unix socket (Rick,
     2026-12-26; how, ruled 2026-12-27), run first, before the cutover's
     first production commit, on a test-only Unix listener in the
     serve-pace probe. The endpoint cannot bind that socket until the
     cutover, so the probe accepts it and runs the endpoint's connection
     handler (`read_head`, `write_response`, `close_gracefully`, generic
     over the stream), with the send buffer of §5.2 set on each accepted
     socket, and records every write that handler attempts. The run of
     2026-12-27 below was produced by an earlier writer in that probe, a
     copy of the rule, before the handler itself was the writer. A Linux
     holder serves through the pinned Tor to requesters whose links are
     shaped to 5,000 and to 7,000 bytes a second; the same handler on a
     TCP loopback port runs
     beside it as the control. It records the holder's longest wait for
     room and whether any wait approaches 30 s. Registered as `BA-T63`
     (`BENCHMARK_ALIGNMENT.md`). Run 2026-12-27: over the Unix socket
     waits approach 30 s at both rates. At 7,000 bytes a second every
     fetch was whole and the longest wait was 28.9 s; at 5,000 waits
     reached 30 s and six fetches were stall cuts. The TCP control cut
     5 of 12 at 7,000. Each wait is the holder's Tor reading a whole
     65,536-byte piece, as Linux's Unix stream socket reports room
     (§5.2)
     ([`serve_pace_unix_socket_20261227.md`](../benchmarks/serve_pace_unix_socket_20261227.md)).
     On that result (Rick, 2026-12-27), and still before the first
     production commit, the same arms run again over the Unix socket at
     effective send buffers of 32 KiB and 16 KiB: unshaped, 7,000 and
     5,000 bytes a second of link, 12 fetches each. It records the
     holder's longest wait for room, the cuts by each rule (the 30 s
     stall bound and the 600 s whole-response bound), and the unshaped
     fetch times against 64 KiB. Registered as `BA-T64`. The size it
     selects is `SH-Q4`'s effective buffer (§5.2). Run 2026-12-27: at
     7,000 bytes a second the 32 KiB holder had three stall cuts and the
     16 KiB holder one, and both waited 15 s or more on most fetches, so
     no size met the 7,000 bar; at 5,000 the 16 KiB holder had no stall
     cut and every counted fetch ended at 600 s, and the 32 KiB holder had
     two stall cuts. The median wait shrank with the buffer and the
     longest did not: at both sizes the holder found no room for up to
     30 s
     ([`serve_pace_unix_sndbuf_20261227.md`](../benchmarks/serve_pace_unix_sndbuf_20261227.md)).
     On that result (Rick, 2026-12-27) the cutover takes 16,384 bytes,
     and the bar's line on waits over 15 s is withdrawn: in Rick's
     reading the long waits follow pauses in the circuit, not the
     buffer. The waits are recorded. The pause bound of §5.5 is measured
     before it is proposed (Rick, 2026-12-27): the socket holder with its
     stall rule off, over the Unix socket at 16,384, the requesters'
     links at 7,000 and at 10,000 bytes a second through a shallow queue
     that drops, at least 24 fetches at each rate, and each completed
     fetch's longest pause recorded. Registered as `BA-T65`, and run on
     2026-12-28: all 52 fetches whole, the longest pause 81.57 s, one
     event in the Tor network seen by two circuits at once; 46 of 52
     paused no more than 8.32 s
     ([`serve_pace_pause_20261228.md`](../benchmarks/serve_pace_pause_20261228.md)).
     The proposed `P` and `A` are in §5.5.
     Windows over TCP is a separate measurement, started on the Unix
     result (Rick, 2026-12-27): the socket holder's TCP mode against the
     Windows holder at effective send buffers of 16,384 and 65,536,
     recording the waits for room, the cuts, and how many bytes the
     kernel accepts past the size asked. Registered as `BA-T66`, and run
     on 2026-12-28: no stall cut on either holder in any arm; at 7,000
     every 16,384 fetch whole, longest wait 16.23 s; at 5,000 every
     fetch ended at the client's 600 s bound, longest wait 22.53 s at
     16,384 and 23.09 s at 65,536; on a shaped link the kernel took one
     65,536-byte piece at a time, at most two, past either size
     ([`serve_pace_windows_tcp_sndbuf_20261228.md`](../benchmarks/serve_pace_windows_tcp_sndbuf_20261228.md)).
3. One pull request for the cutover, because the producer and its callers
   move together: `ServeTarget` and the Unix listener in `shekyl-p-serve`'s
   new `listen` module; `PortLinePath` beside the renderer; `Owner::forward`
   and `send_add`; `read_head` and `close_gracefully` are already generic
   over the stream (the probe's handler); the host's three start
   variants (§4.6); every caller of the endpoint's address (below); the
   tests of §5.4; invariant 4's comments reworded for the new target.
   The Unix connection drains through the same `close_gracefully` (§5.3).
   `OnionPort::loopback` and
   `TargetNotLoopback` stay for a TCP onion. `SEND_BUFFER_BYTES` is
   16,384 bytes (§5.2). Its comment and its assertion's message
   say "the slowest pace this buffer is sized for"; the comment cites the
   acceptance run's figures for the transport the build serves over, and
   names BA-T62 as the TCP figure (the working floor through Tor measured
   between 7,000 and 10,000 bytes a second of link); §1's "the slowest
   pace served" changes to match (Rick, 2026-12-27). Its acceptance is
   `BA-T63`'s arms run again on the cutover's build, on that buffer
   (Rick, 2026-12-27; amended the same day on `BA-T64`): at 7,000 bytes
   a second, no stall cut on a circuit that stayed up; at 5,000, no
   stall cut; unshaped, every fetch that reaches the holder whole, with
   no median line, since a median through Tor measures the network, not
   the code (Rick, 2026-12-28). The waits for room are recorded and are not part of the
   bar. At 7,000 a stall cut counts against the bar only when the bytes
   the requester had received were below `SH-15`'s pace line
   (`A` = 120 s) at the cut; every stall cut is recorded with that
   replay. The timeline it reads is the requester's, test-only, and
   nothing per request is added to the production holder (Rick,
   2026-12-28). The run is `BA-T67`: the production holder and the
   probe's socket holder in one session, at least 12 fetches in each
   arm on each, with the socket holder's waits recorded beside
   `BA-T64`'s at 16,384 (Rick, 2026-12-28). Run 2026-12-28
   ([`serve_target_acceptance_20261228.md`](../benchmarks/serve_target_acceptance_20261228.md)):
   unshaped, every fetch whole, and the production holder's median
   7.69 s against today's 12.17 s, but the socket holder's 23.78 s; at
   7,000 no stall cut that counts on either holder; at 5,000 one stall
   cut on each. The cutover is accepted on that 5,000 result, which is
   not run again: no fetch at 5,000 finishes, and the 30 s stall rule
   is replaced by `SH-15`'s before alpha.14 (Rick, 2026-12-28). The
   unshaped arm was run again alone on a quieter holder host
   (2026-12-28, 20:40Z): every fetch that reached its holder was whole,
   and seven fetches did not reach the production holder's onion. Two
   production holders started fresh together, at `63a8e0491a` and
   `7add1d3861`, were reached by all 24 of their fetches, 60 s and
   10 min after publishing. The holder was not restarted during the
   run: it started and published its onion once, and every requester
   dialled after that publish (the record's "Not a restart"). The seven
   are recorded as unexplained and do not block the cutover, and the cutover takes no further
   acceptance runs (Rick, 2026-12-28).
4. `SH-14`, in its own pull request right after the cutover's and
   before `SH-15`'s (Rick, 2026-12-28): on Windows the host accepts a
   connection only when its other end belongs to the Tor it launched,
   and closes any other before reading, on the conditions of §4.2. It
   gates alpha.14. Built (§4.2, "`SH-14`, as built").
5. `SH-15`, in its own pull request after `SH-14`'s (Rick,
   2026-12-28), on these conditions. It gated alpha.14. Built (§5.5,
   "As built"). Its acceptance run is `BA-T68`
   ([`serve_sh15_acceptance_20270101.md`](../benchmarks/serve_sh15_acceptance_20270101.md)),
   run 2027-01-01 to 01-02 and accepted with no rerun, closing the
   alpha.14 gate (Rick, 2027-01-01). Every arm met the bar but Linux at
   7,000, where one fetch was cut slow while its circuit stayed up; that
   line is recorded as missed and accepted, not met, because its
   requester received 4,686 bytes a second, below the 5,000 a whole
   shard in 600 s needs, and its longest wait for room, 9.2 s, is no
   evidence on `P`. **For later runs the 7,000 line reads:** no pause
   cut, and no slow cut of a fetch whose requester was receiving at
   least 5,000 bytes a second of response. Its arms and bar are RULED
   (Rick, 2027-01-01):
   - the run includes Windows, runs on the merged head, and gates
     alpha.14, not the merge; `SF-D14`'s build does not wait for it;
   - unshaped and at 7,000 bytes a second of link: every fetch that
     reaches the holder is whole, with no pause or slow cut while its
     circuit stays up. Any such cut at 7,000 goes to Rick with its
     timeline, as evidence on `P`. A fetch the client's own 120 s gap
     limit ends is counted as a pause;
   - at 5,000 bytes a second of link: no pause cut, and every cut
     counted as slow or overrun (the replay puts the Unix slow cuts at
     366 to 463 s, §5.5); Windows is recorded, not judged;
   - a stopped reader: unshaped, a requester that stops reading after
     262,144 bytes and keeps the connection open, four fetches per
     holder. Each is counted as one pause cut, 120 s after the holder's
     last accepted byte, give or take 2 s, and the bytes the holder had
     accepted by then are recorded. The probe's requester has this mode
     (`SERVE_PACE_STOP_AFTER`);
   - at least 12 fetches in each of the other arms, on each holder, with
     the host's load recorded.
   - it has its own acceptance run, with the rule live (Rick,
     2026-12-28);
   - one test ties the fetch client's `body_stall` to the holder's `P`;
   - `serving_cuts` counts pause cuts and pace cuts apart, under the
     names `pause` and `slow`, worded as "the pause limit" and "the
     start allowance" without their figures, which stay in §5.5;
     `overrun` is unchanged, and the `stall` row is deleted with no
     alias (names RULED, Rick, 2026-12-28);
   - `StallBound` is deleted with the 30 s rule; if the probe still
     needs to serve with the pause rule off, the `Off` variant itself
     is gated to test and bench builds;
   - §5.5 gives the cut times a requester actually sees: beside the
     ideal ones, those with the measured lead of accepted over
     delivered bytes, Windows's from `BA-T66` and Unix's from `BA-T64`
     and `BA-T65`;
   - `ARCHIVAL_BOND_SIZING.md` is corrected in the same pull request:
     `served_count` counts responses written whole to the holder's
     socket, on every platform, so it is an upper limit on responses
     delivered, and the organic estimate built on it is an upper limit
     too; the correction gives `BA-T66`'s figure and says a delivered
     count waits for requester progress (Rick, 2026-12-28).

**Callers of the endpoint's address**, all of which change in step 3:
`shekyl-p-host/src/host.rs` (the one production use) and its `serve_addr`
accessor; the test forwarder `shekyl-p-loopback`, which tunnels over a
`TcpStream`; and tests in `shekyl-p-serve`, `shekyl-p-host`,
`shekyl-archival-fetch-sched`, `shekyl-bundle-producer`,
`shekyl-engine-core` and `shekyl-sp-t3-spike`. Nothing in the GUI wallet
or the stressnet harness reads it.

**If the build misses alpha.14**, the release notes carry the limit: a
serving host on macOS does not serve a requester slower than about 9,300
bytes a second. That figure was measured against a lab peer reading the
socket directly, not through Tor, and no serving pace was measured
through Tor on macOS (§0.2 item 13; Rick, 2026-12-27). The Mac runs
through the pinned Tor were the Unix-socket fetch of §2 and the close
of §5.3.
