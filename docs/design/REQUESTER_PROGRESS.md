# Requester progress: the fetch client acknowledges what it reads

**Status:** OPEN, Round 0 (rule 126). Rick opened the round and gave
its frame on 2026-12-24 (§0.2), ruled its five questions on 2026-12-25,
`RQP-Q3` on 2026-12-26 (§6), and ruled `RQP-10` the same day on the pull request: `RQP-1`,
`RQP-7`, `RQP-8` and `RQP-10` are RULED, the 64 KiB step of `RQP-2` is an
Assumption the pre-flight confirms, and the other proposals stay
PROPOSED. The round does not gate alpha.14 and stays PROPOSED for after
the cut (`RQP-Q3`, Rick, 2026-12-26); its pre-flight is authorized (§8). Nothing is built. One part is
measured, the end of a response (§2, §3.10). The round was written
against the endpoint's 30 s write-stall rule and the client's 30 s gap
bound. `SH-15` replaced both on 2027-01-01 with a 120 s pause limit,
a pace line, and a client gap bound of the same 120 s
([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §5.5). Where the
round names the 30 s rule, it is the rule of its time; its arms are
restated against the pause limit when the round is next opened.

**Decision authority:** this document proposes; Rick rules.

**Pinned sha:** `2d573b998f`, the tree this round's code facts were read
at.

**Identifiers:** `RQP-1…RQP-10` for the proposals and `RQP-Q1…RQP-Q5` for
the questions, a family of its own. The round changes the shard route
(`RF-R1`), the fetch client (`SF-`) and the serving endpoint's stall
rule (`SH-11`), and belongs to none of them alone.

---

## 0. The round in one page

### 0.1 What is wrong

`shekyl-p-serve` decides that a requester has stopped reading when one
write finds no room in its socket for 30 seconds. Room is the kernel's
report, and what it reports is the state of buffers between the endpoint
and Tor, not what the requester has read.
[`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §2 measured how far
apart those are over TCP loopback: with a peer reading 5,000 bytes a
second throughout, the sender went 104.6 s without room on macOS and
213.8 s on Windows. A Unix socket closes the gap on Linux, macOS and
FreeBSD (`SH-4`). The pinned Windows Tor does not connect to a Unix
socket, so Windows has no such fix. Windows serves over TCP loopback
and is not held: a slow requester can be cut there until this round is
built (Rick, 2026-12-24, `SERVE_TARGET_SOCKET.md` §4.2).

The same fault was found once before from the other side: a kernel-sized
send buffer hid progress from the same clock, and honest readers on slow
circuits were cut at 2,654,208 bytes. A 64 KiB send buffer answered that.
Both answers shape a buffer so that the kernel's report tracks the
reader. This round stops asking the kernel.

### 0.2 The frame, as ruled

Rick, 2026-12-24. These are the round's inputs, not its proposals:

1. Requester progress is a round of its own, PROPOSED, for every
   platform.
2. The fetch client acknowledges bytes read.
3. The holder never sends more than a fixed window past the last
   acknowledgement. The window starts at 512 KiB.
4. The stall rule becomes 30 s with no new acknowledgement.
5. Views and challenges acknowledge identically.
6. Windows serving is not held (Rick, 2026-12-24, on this round's
   review; it amends the frame's "held until this is built"). The
   limit the frame named, readers below about 70,000 bytes a second cut
   over TCP on Windows, was measured against a lab peer, not Tor
   (§3.9). What that reader does through Tor is §8 item 1.
7. Whether this makes alpha.14 comes to Rick with the round (`RQP-Q3`,
   RULED 2026-12-26: it does not gate alpha.14).

Item 5 was given with "(invariant 7)". Two rules meet there, and the
round holds both. Invariant 7
([`ARCHIVAL_CHALLENGE_MECHANISM.md`](ARCHIVAL_CHALLENGE_MECHANISM.md)
§9.6.1) is persona against persona: two personas are indistinguishable
to a client at the header, timing-shape and error-response level. A
challenge against a view is `SF-D1`
([`ARCHIVAL_SHARD_FETCH.md`](ARCHIVAL_SHARD_FETCH.md)): one request
mechanism, so a holder cannot tell which it is answering.

### 0.3 What the round proposes

| Item | Proposal | Where |
| --- | --- | --- |
| `RQP-1` — RULED (`RQP-Q2`) | An acknowledgement is one fixed byte the client writes on the same connection, after the request head, for each step of the response it has read | §3.1 |
| `RQP-2` — PROPOSED; the 64 KiB is an Assumption (`RQP-Q4`) | The step is 64 KiB of response body, counted where the client reads its socket | §3.2 |
| `RQP-3` — PROPOSED | The holder never has more than the window, 512 KiB, sent and not acknowledged | §3.3 |
| `RQP-4` — PROPOSED | The stall rule: 30 s in which an acknowledgement is owed and none arrives ends the connection, and so does 30 s without room when none is owed. The 600 s bound on the whole response stays | §3.4 |
| `RQP-5` — PROPOSED | The acknowledgement stream is untrusted input: one byte value, a checked count, and a close with nothing said for anything else | §3.5 |
| `RQP-6` — PROPOSED | No caller and no persona can acknowledge differently: the step, the window and the clock are constants, and the client's callers cannot reach them | §3.6 |
| `RQP-7` — RULED (`RQP-Q1`) | No negotiation. The route's contract changes on one release for every node | §3.7 |
| `RQP-8` — RULED (`RQP-Q5`) | The endpoint's send-buffer rule stops carrying the stall rule; the 64 KiB send buffer stays | §3.8 |
| `RQP-9` — PROPOSED | On Windows, the stall rule stops reading what the loopback reports; Windows serves meanwhile | §3.9 |
| `RQP-10` — RULED (Rick, 2026-12-25) | The holder ends the stream only after it has read every acknowledgement the response owes, and the client sends nothing after the last | §3.10 |

---

## 1. What is there now

Read at the pinned sha.

**The exchange.** One request for each connection. The client
(`rust/shekyl-p-fetch/src/client.rs`, `request_bytes`) writes
`GET /shard/{id} HTTP/1.1`, one header (`shekyl-pass-request`, 146 hex
characters) and a blank line, in one write. It writes nothing after
that, and drops the connection when it has read the response and seen it
close. The stream is one `TcpStream` to the local Tor's SOCKS port and
is not split.

The endpoint (`rust/shekyl-p-serve/src/serve.rs`) answers with a head of
exactly two headers, `content-type` and `content-length`, then the body:
the shard's frame, streamed from the store 64 KiB at a time
(`WRITE_CHUNK_BYTES`), then a fixed-width envelope of 1,356 bytes. A
shard's archival length is at least `SHARD_LENGTH`, 3,000,000 bytes, and
overshoots by less than one transaction.

**There is no version on the route.** No header, path token or
capability says which contract a peer speaks, and the route's own
comment forbids minting one (`rust/shekyl-curve-tree/src/serving_route.rs`,
`ROUTE_PREFIX`): the closed header set is a fingerprint. The endpoint
ignores a request header it does not know. The client refuses a
response header it does not know (`Malformed`, and that holder is not
tried again for the read).

**What the endpoint does with bytes after the head today.** It does not
read them while it writes. It reads only in `close_gracefully`, which
shuts its write half and discards what arrives for up to 2 s
(`DRAIN_TIMEOUT`). One edge: `read_head` returns everything its last
read took, and `parse_request` runs a UTF-8 check over all of it, so
non-UTF-8 bytes arriving in the same read as the head's end turn the
request into the bare 400.

**The clocks.** On the endpoint: `WRITE_STALL_TIMEOUT` 30 s for one
write with no room (since 2027-01-01, `SH-15`'s pause limit and pace
line), `WRITE_TIMEOUT` 600 s for the whole response, and a
const assertion that ties the send buffer to the slowest pace served,
`SHARD_LENGTH` in `WRITE_TIMEOUT`, 5,000 bytes a second. On the client
(`Timeouts::DEFAULT`): 30 s for one read with no bytes (120 s since
`SH-15`), 600 s for the whole body, and both callers use the one value.

**What holds "one request, two callers" today.** `SF-D1` and `SF-D7`,
and tests on both ends: `a_request_differs_from_another_only_in_its_nonce`
(`shekyl-p-fetch`), `a_challenge_read_and_an_organic_read_differ_only_in_the_nonce`
(`shekyl-bundle-producer`), `two_personas_are_header_identical` and
`every_invalid_request_is_the_one_bare_400_held_or_not`
(`shekyl-p-serve`).

**Nothing in the tree acknowledges on a wire.** The link layer's
`Window` is a cover-traffic emission length, not flow control. The RPC
channel's progress record (`RT-O38`) goes from node to client and says
the node is alive; it does not say a call is getting anywhere.

---

## 2. What is measured, and what is not

Measured, and recorded elsewhere:

- The sender's wait for room against a peer reading 5,000 bytes a
  second, on three systems and two transports
  ([`serve_target_room_20261224.md`](../benchmarks/serve_target_room_20261224.md)).
- Honest fetches on the testnet as slow as 8.9 KB/s, and whole shards
  served in 412 s and 423 s
  ([`SHARD_VIEW_FETCH.md`](SHARD_VIEW_FETCH.md), `SV-D11`'s kept data).

- What a byte the requester sends after the holder has ended the
  stream does to the response, through the pinned Tor on Linux
  ([`serve_target_close_20261224.md`](../benchmarks/serve_target_close_20261224.md)):
  with 262,144 bytes of a 1 MiB body still unread, the requester lost
  the end of it in 10 requests of 10, over TCP and over the Unix socket,
  even with the holder reading on; with the stream kept open until the
  holder had read that byte, it lost nothing, 10 of 10. With 4,096
  bytes unread nothing was lost either way. On macOS, through the
  pinned Tor, nothing was lost in any case. §3.10 is built on the
  Linux rows: a requester on Linux is enough to need it.

Not measured, and owed before this round's figures can be trusted (§8):

- how long one acknowledgement byte takes to travel from a client back
  to a holder through a Tor onion circuit, while the same circuit
  carries the response the other way;
- what a 512 KiB window costs a fast fetch;
- whether anything between the client's write and the endpoint's read
  holds a single byte back (Tor's cell packing, the SOCKS hop).

The 512 KiB window is the frame's starting figure. The 64 KiB step is
an Assumption (`RQP-Q4`). Neither has a measured basis yet, and rule 126
does not let them be built without one: the pre-flight gives it (§8).

---

## 3. The design

### 3.1 `RQP-1` — RULED: what an acknowledgement is

After its request head, the client writes one byte for each step of the
response body it has read. Every acknowledgement is the same byte. The
holder counts them: `n` bytes received means `n` steps read.

The message carries no number. A count the holder keeps cannot be
malformed, cannot go backwards, and has no width to bound; the only
things a client can get wrong are the byte's value and sending one that
is not owed (§3.5). A cumulative count in a fixed-width field says the
same thing with more to check, and is in §7.

Nothing else changes on the wire. The request head, the response head,
the body and the envelope are the bytes they are today. The closed
header sets stay closed.

### 3.2 `RQP-2` — PROPOSED: the step, and where the client counts

The step is 64 KiB of response body: the head is not counted, and the
envelope is counted as body, since it is the body's last bytes on the
wire.

The client counts where it reads its socket (`BodyReader`'s `received`,
`rust/shekyl-p-fetch/src/body.rs`), not where a transaction is checked
or handed to the caller's sink. So an acknowledgement says "these bytes
left the network". A client that stops reading its socket stops
acknowledging, which is the fact the holder wants.

The client does not read its socket while it checks a transaction: the
reader hashes each entry and hands it to the sink on a blocking task and
waits for it. So that work sits between reads, and it paces the
acknowledgements. Today it is the same work for every caller: the hash
is over the same bytes, and every production caller passes the one sink
that discards (`DiscardTxs`). §3.6 makes that a condition and not a
coincidence.

The last step is never completed unless the body's length is a multiple
of the step. No acknowledgement is sent for a part step, and nothing
waits for one (§3.4).

At the slowest pace the endpoint serves, 5,000 bytes a second, a step
takes 13.1 s. The const assertion that today ties the send buffer to
that pace is restated on the step: one step at the slowest pace fits
inside the stall bound, with the remainder left for the
acknowledgement's journey back. The pre-flight measures that journey;
if 16.9 s is not enough margin on a slow circuit, the step shrinks, the
bound does not grow.

**Assumption (`RQP-Q4`, Rick, 2026-12-25):** the step is 64 KiB until
§8 item 2, the acknowledgement's journey, confirms it.

### 3.3 `RQP-3` — PROPOSED: the window

The holder writes body bytes only while the bytes it has written, less
the bytes acknowledged, are under the window: 512 KiB, eight steps. At
the window it stops writing and waits for an acknowledgement.

"Written" is what the endpoint's socket has accepted. The endpoint does
not buffer the difference: it reads the next chunk from the store only
when it may send it, as it does today.

What the window bounds is how much of a response can sit between the
holder and a requester that has stopped reading: in the endpoint's
kernel, in the holder's Tor, and along the circuit. Today that is
whatever those buffers take, which on Windows was more than 2 MB at the
first hop alone.

### 3.4 `RQP-4` — PROPOSED: the stall rule

An acknowledgement is owed whenever the bytes written and not
acknowledged amount to a step or more. The connection ends when an
acknowledgement has been owed for 30 s without one arriving. Each
acknowledgement starts the clock again if another is still owed, and
stops it if none is.

- **The tail.** After the last whole step is acknowledged, less than a
  step remains, nothing is owed, and the clock does not run. The
  endpoint finishes writing. It ends the stream only once every
  acknowledgement the response owes has been read (§3.10), which this
  same clock bounds: an owed acknowledgement that does not arrive in
  30 s ends the connection as it would mid-body.
- **A write that finds no room, while an acknowledgement is owed,** is
  covered by the rule above: bytes that do not move are bytes not
  acknowledged.
- **A write that finds no room for 30 s while no acknowledgement is
  owed also ends the connection.** This is today's rule, kept for the
  one case the new one does not reach: a requester that acknowledges
  everything it is sent and reads none of it. Nothing is owed, so the
  first clock is off, and without this arm it would hold a slot until
  the 600 s bound for the price of a few bytes. An honest reader cannot
  meet this arm if the claim in §8 item 6 holds: with less than a step
  unread anywhere between the two ends, the endpoint's socket has room.
  That claim is not measured, and the arm is not built until it is.
  `WRITE_STALL_TIMEOUT` keeps its value and times both arms.
- **The whole response keeps its bound.** `WRITE_TIMEOUT`, 600 s, stays.
  It is what bounds a requester that acknowledges just often enough,
  as it bounds one that reads just fast enough today.
- **The client's own clocks do not change.** It still gives up on a
  holder that sends nothing for 30 s.

The rule is the same on every platform and over either local transport,
because nothing in it reads a kernel buffer.

### 3.5 `RQP-5` — PROPOSED: the acknowledgements are untrusted input

Rule 44 applies: these are a peer's bytes.

- **One value.** A byte that is not the acknowledgement byte ends the
  connection.
- **Never more than owed.** The holder keeps the count of steps
  acknowledged in a checked integer. An acknowledgement that would put
  the acknowledged bytes past the bytes written ends the connection. So
  a client cannot open the window ahead of what it was sent, and the
  count is bounded by the response's length over the step.
- **Bounded reading.** The holder reads acknowledgements into a small
  fixed buffer and never holds more than it has counted. A client that
  floods bytes is ended by the rule above on the first one not owed.
- **Reading does not wait on writing.** The holder reads
  acknowledgements whether or not a write is in progress. If it read
  them only between writes, a write waiting for room, which is the slow
  reader's case, would keep it from counting acknowledgements that had
  arrived, and it would cut a requester that was acknowledging on time.
  A test holds it: the holder's write is blocked, acknowledgements
  arrive, and they are counted.
- **What a refusal looks like.** The connection is closed and nothing
  more is written: the same thing a requester sees from the stall rule
  today. No new status, no new response byte.
- **Bytes that arrive with the head.** An honest client cannot send an
  acknowledgement before it has read 64 KiB of the response, so none
  arrives with the head. The endpoint still has to take the head as
  ending at its blank line and treat what follows as the
  acknowledgement stream, so that such bytes meet the rules above and
  not the head's UTF-8 check.
- **Responses with no body.** A 400, 404 or 503 has no body, so no
  acknowledgement is owed or sent, and one received is not owed.

A client that acknowledges without reading is the case to look at
hardest, because the acknowledgement is its word and nothing checks it.
The holder writes on, the bytes pile up between the two ends, and a
write finds no room. If the client acknowledged everything, nothing is
owed and §3.4's second arm ends the connection 30 s later. If it
acknowledged less, an acknowledgement is owed and the first arm does.
Either way it is cut about 30 s after bytes stop moving, as a requester
that stops reading is today. Without the second arm this client would
be a regression: 600 s of a slot for a few bytes, where a dripping
reader has to take the whole response to hold one that long.

### 3.6 `RQP-6` — PROPOSED: nobody acknowledges differently

- **Callers (`SF-D1`).** The acknowledgement is written inside the
  client's body reader, at the socket read. No caller passes a
  parameter that reaches it, as no caller chooses the SOCKS credentials
  today. Every production caller already shares one timeouts value and
  the one discarding sink. The existing wire-tap test, which compares a
  challenge read and an organic read end to end, is extended to the
  client's bytes after the head and to when they are written relative
  to bytes read.
- **The sink is on the read path, so it is part of the pattern.** A
  caller whose sink did real work between reads would acknowledge at a
  different rhythm, and a holder could learn the caller from it. The
  condition this round adds: a sink that does more than discard does not
  run between socket reads. If a caller ever needs one, the reader hands
  it the bytes and reads on. The test above fails on a sink that delays
  an acknowledgement.
- **Personas (invariant 7).** The step, the window and the bound are
  constants of the endpoint, not settings. A persona cannot be told from
  another by how far it sends ahead or by when it cuts.
- **Logging (invariant 5).** Nothing about acknowledgements is logged:
  not their count, not their timing, not that a connection was ended for
  one. The endpoint keeps two aggregate counts, of the connections its
  stall rule has ended and of those its 600 s whole-response bound has
  ended, a connection in one count only (Rick, 2026-12-25), as it counts
  responses served, and nothing for each request. They are read at the
  detailed level of the staking status read (`STAKING_SERVICE.md`
  STS-Q8), `staking_info`'s `serving_cuts`, which `get_wallet_info` does
  not carry, and nowhere else, and nothing is logged when they move.

One thing does become visible that was not: a holder now sees, a step at
a time, how fast a requester reads. It could already estimate that from
its own writes. The pattern is the same for every caller, so it tells a
holder the circuit's pace and nothing about who is asking.

### 3.7 `RQP-7` — RULED: no negotiation, one release

The route has no way to say which contract a peer speaks, and gaining
one would add a distinguishing mark to a request that was built to have
none. So the two contracts cannot run side by side by negotiation.

What happens when they meet:

| | Holder without this round | Holder with it |
| --- | --- | --- |
| **Client without** | today | every response longer than the window stops at 512 KiB and is ended 30 s later. Every shard is longer than that. No fetch succeeds |
| **Client with** | loses the end of every response it has not read when the holder ends the stream: the holder writes the whole body at once and ends it, and the client's next acknowledgement, sent after that end, costs it what it had not read (§3.10, measured) | the round |

So neither half works against the other: a new holder serves only new
clients, and a new client loses the end of each response it fetches
from an old holder. That is measured for the late acknowledgement, not
run as the two programs (§8 item 7).

The proposal is that the client and the endpoint change in one release and every node takes it, a coordinated upgrade
under rule 175, and that
[`ARCHIVAL_SERVING_ROUTE.md`](ARCHIVAL_SERVING_ROUTE.md) records it as
the route's named reopening. Ruled so (`RQP-Q1`, Rick, 2026-12-25):
one release, not a second path beside the first.

### 3.8 `RQP-8` — RULED: the send buffer stops carrying the rule

Today's assertion ties the endpoint's send buffer to the stall bound,
and `SH-Q4` restates it on the effective size. Once the stall rule reads
acknowledgements, no size of that buffer can make the rule wrong. The
buffer still decides how much the endpoint hands the kernel at once.

The const assertion is restated on the step (§3.2). The per-connection
send buffer stays (`RQP-Q5`, Rick, 2026-12-25), at the size `SH-Q4`
sets: 16,384 bytes effective from the Unix-socket cutover (`SH-Q4`
amended, Rick, 2026-12-27). So does
`SH-Q4`'s test of its effective size, which is the test of that buffer. `SH-11` stays as ruled for
the Unix build until this round is built: the Unix socket build does not
wait for it.

### 3.9 `RQP-9` — PROPOSED: Windows

Windows serving is not held (§0.2 item 6). It serves over TCP
loopback with the 30 s stall rule unchanged. A requester slower than
about 70,000 bytes a second was expected to be cut there. That figure was
measured against a lab peer, not Tor: one refill over TCP loopback took
2,097,152 bytes, which a peer reading the socket directly must take
inside the 30 s stall bound (`SERVE_TARGET_SOCKET.md` §4.2). Through Tor
it does not hold (§8 item 1). No Windows limit goes in alpha.14's release notes
(`RQP-Q3`). When this round is built, the stall rule no longer
depends on what the Windows loopback reports, and the slowest-pace test
can be written for Windows as it is for the Unix socket. `SH-14`, who
may connect to the Windows serve port, is separate
(`SERVE_TARGET_SOCKET.md` §4.2).

### 3.10 `RQP-10` — RULED (Rick, 2026-12-25): the holder ends the stream after the last acknowledgement

A response of `n` whole steps owes `n` acknowledgements. The client
sends exactly those, as it reads, and nothing after the last: a part
step at the end is never acknowledged (§3.2). The holder writes the
body, then reads until it has all `n`, and only then ends the stream,
through the drain as today. A response shorter than one step owes none
and ends as soon as it is written.

**Why.** Measured through the pinned Tor
([`serve_target_close_20261224.md`](../benchmarks/serve_target_close_20261224.md)):
a byte the requester sends after the holder has ended the stream costs
the requester the part of the body it had not yet read. The requester's
own Tor, on the stream's end, stops reading the requester's connection
and closes it once its buffer has gone into the kernel; closed with the
requester's byte unread, that socket is reset and the kernel drops what
it still held. With 262,144 bytes unread the requester got about
915,000 of 1,048,576, in 10 requests of 10. Reading on at the holder
after the end did not help. Keeping the stream open until the holder had
read the byte saved every body, 10 of 10, over TCP and over the Unix
socket. A byte the holder has not read when it closes is the drain's
job (`SERVE_TARGET_SOCKET.md` §5.3). A byte a client sends after the
stream has ended costs that client the end of its own response, and
nothing at the holder changes that.

**What it bounds.** Nothing new. After the body is written, the slot is
held by §3.4's one clock. An owed acknowledgement that does not arrive
within 30 s ends the connection. An acknowledgement that arrives while
another is still owed starts that clock again, and `WRITE_TIMEOUT`
(600 s) still bounds the whole response. A requester that sends none of
the acknowledgements still owed is cut when that clock runs out, as one
that stops reading is. A requester that sends them and withholds the
last starts the clock again with each one, as one that acknowledges
just often enough does. Either loses only its own tail.

**What it costs the holder.** The slot is held while the last steps
travel to the requester and the acknowledgements travel back, instead of
being freed when the last byte enters the kernel. With a 512 KiB window
that is at most eight steps in flight.

---

## 4. A ruling this round has to answer

`WSZ-5` ([`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md)) rejected a
per-interval progress rule for the link layer: it misjudges honest slow
peers, an attacker sidesteps it by dripping at the floor rate, and an
on-path adversary can close an honest session by delaying one interval.
The link layer took a deadline fixed at admission from a floor rate
instead.

This round does not add a per-interval rule to the fetch route. The
route has had one since the serving loop was built: 30 s with no room.
The round changes what that interval measures, from a buffer to the
requester. Against `WSZ-5`'s three objections:

- **Honest slow peers.** The floor is unchanged at 5,000 bytes a second,
  under the slowest honest fetch on record, 8.9 KB/s. Today's rule
  misjudges honest peers above that floor on two systems; this one is
  what stops it.
- **Dripping at the floor.** Unchanged. The 600 s bound on the whole
  response is what answers it, with the cap on requests in flight.
- **An on-path adversary delaying one interval.** Unchanged in kind: a
  party on the circuit who can hold acknowledgements for 30 s can hold
  the response for 30 s today, and the client's own 30 s read bound ends
  the fetch either way.

Whether the fetch route should instead take the link layer's shape, one
deadline fixed at admission, was `SV-D11`, and it was rejected on
measurements: it would cut honest slow holders. That stands.

---

## 5. Who is attacking, and what they get

| Attacker | Today | With the round |
| --- | --- | --- |
| **A requester that stops reading** | holds a slot until the kernel reports no room for 30 s, which on Windows and macOS over TCP can be minutes late | holds a slot for 30 s after the last step it acknowledged, on every system |
| **A requester that acknowledges without reading** | not applicable | the holder writes until a write finds no room, and ends the connection 30 s later (§3.4's second arm). Without that arm: a slot for 600 s for a few bytes, which is worse than today |
| **A requester that acknowledges ahead, or sends other bytes** | bytes after the head are ignored | ended at the first byte not owed or not the acknowledgement byte |
| **A requester that reads at just the floor** | served, bounded by 600 s | the same |
| **A holder that wants to tell a challenge from a view** | cannot, by `SF-D1` | cannot: one client, one reader, constants no caller reaches (§3.6) |
| **A client comparing two personas** | cannot at the header, timing-shape and error level | cannot: the window and the cut are constants |
| **A party on the circuit** | can delay or cut the stream | the same; delaying acknowledgements for 30 s ends the connection, as delaying the response does today |

---

## 6. Questions, and their rulings

Ruled by Rick in session: four on 2026-12-25, `RQP-Q3` on 2026-12-26.

- **`RQP-Q1` — RULED: one release.** How the contract changes. One release that
  every node takes, with the route's path unchanged (proposed), or a
  second path under `/shard/` that both callers use, served beside the
  first until the first is retired. The second lets old and new run
  together and costs a request that says which contract it speaks,
  which is a mark on the wire for as long as both exist.
- **`RQP-Q2` — RULED: one fixed byte per step.** The acknowledgement's
  form: one fixed byte for each step (proposed), or a cumulative count
  in a fixed-width field.
- **`RQP-Q3` — RULED (Rick, 2026-12-26): requester progress does not
  gate alpha.14.** The round stays PROPOSED for after the cut. The
  reading, on the pre-flight's first item (§8 item 1, BA-T60 and
  BA-T61): a reader that will not read is cut on every system by Tor's
  own stop signal, and no circuit at 10,000 bytes a second or above that
  stayed up on a full link was cut. No Windows limit goes in alpha.14's
  release notes; the 70,000 bytes a second such a limit would have named
  was measured against a lab peer, not Tor (§3.9). The pre-flight is
  authorized (Rick, 2026-12-25). The change is small in code: the
  client's body reader, the endpoint's write loop, and their tests. It
  is not small in what it needs first: measurements through real Tor
  circuits on three systems (§8), and a release every node takes. The
  Unix socket build does not depend on it.
- **`RQP-Q4` — RULED: 64 KiB, as an Assumption the pre-flight
  confirms (§3.2).** The step: 64 KiB is proposed because it is the
  size both ends already read and write in, and it leaves 16.9 s of the
  bound for an acknowledgement's journey at the floor pace. A smaller
  step gives more margin and more bytes on the way back.
- **`RQP-Q5` — RULED: the 64 KiB send buffer stays (§3.8).** Whether `SEND_BUFFER_BYTES`
  and its effective-size test (`SH-Q4`) stay once the stall rule no
  longer reads them, decided on the pre-flight's figures.

---

## 7. Considered and not proposed

| Alternative | Status | Why | Reopens if |
| --- | --- | --- | --- |
| A cumulative byte count in each acknowledgement | REJECTED (`RQP-Q2`) | the same fact with a field to bound, a direction to check and a width to choose | the step needs to vary within one response |
| Acknowledging at the transaction, where the client has checked the bytes | NOT PROPOSED | the acknowledgement would then wait on the check and on the sink by design, and a transaction can be larger than a step, so the step would no longer bound the wait | the frame is changed to acknowledge verified bytes |
| Clients acknowledge one release before holders enforce | REJECTED | measured not to work: a client that acknowledges, against a holder that ends the stream when the body is written, loses the end of each response it has not read (§3.7, §3.10) | never, while the stream's end is Tor's |
| A response header that announces the window | REJECTED | the client refuses unknown response headers, and the header set is a fingerprint | never, while the header set is closed |
| A request header that asks for the new contract | REJECTED | the endpoint ignores unknown request headers, so an old holder would not refuse it; and it marks the request | a second contract is ever chosen over `RQP-Q1`'s one release |
| The client stops acknowledging once the window covers the rest of the body, and the holder ends the stream as soon as it is written | NOT PROPOSED | it has no late byte either: the holder can write the rest only after reading the acknowledgement that let it, so nothing is unread at its end, and it frees the slot sooner. Not chosen, on reasoning and not on a measurement: the client would have to know the window to know when to stop, so the window, an unmeasured starting figure, would become part of the client's contract and any later change to it a release every node takes; with the holder waiting, the client acknowledges every step and the window stays the holder's alone (§3.3). And the last window would be watched only by §3.4's second arm, the kernel's report of room, which §8 item 6 measures with less than one step unacknowledged, not with a window's worth | the window is fixed for good, and §8 item 6 is extended to a full window unacknowledged and the second arm holds there on every system and transport |
| A deadline fixed at admission, as the link layer's | REJECTED (`SV-D11`) | cuts honest slow holders on the measurements kept there | the slowest honest fetch is shown to be far above the floor |
| A longer stall bound on Windows | REJECTED | a timer stretched to fit a structural fault; and a persona would differ by platform | never |
| Acknowledgements on a second connection | NOT PROPOSED | a second circuit for one read, and a way to tie two circuits together | the client's stream cannot be written while it is read |

---

## 8. The pre-flight — AUTHORIZED (Rick, 2026-12-25)

Each item is run and recorded before the first production commit
(rule 126). It does not gate alpha.14 (`RQP-Q3`, Rick, 2026-12-26).

1. **A slow fetch from a Windows holder.** Fetches throttled to known
   paces, through real Tor, against a Windows holder: is each cut, and
   when. It is two runs (Rick, 2026-12-26). **`RQP-Q3` was read on the
   first run, the Linux holder's run, the slow-circuit run, and the
   pinned Tor's stop and resume thresholds, and ruled (§6).** The
   question they answer: does the stall rule cut an
   honest requester on a slow circuit, or only a reader that will not
   read?
   - **The pre-flight's record (BA-T60), now.** On the estate's Windows
     host, beside its node, which keeps running and is not touched: the
     holder is `shekyl-p-host` and `shekyl-p-serve` launching the pinned
     Tor; the requester is the real fetch client, throttled, from a
     build VM through real Tor. Paces of 5,000, 10,000, 20,000 and
     70,000 bytes a second and an unthrottled control, at least ten
     fetches each. For each pace, both totals before and after, and what
     the requester saw: whole or cut, at what byte and time. The onion
     is removed at the end. The two programs are
     `shekyl-p-loopback`'s ignored tests `serve_pace_holder` and
     `serve_pace_requester`. **Run 2026-12-26
     ([`serve_pace_windows_20261226.md`](../benchmarks/serve_pace_windows_20261226.md)):**
     whole 12, 12, 10, 5 and 2 of 12, unthrottled down to 5,000 bytes a
     second; every other fetch cut by the stall rule at the holder 37 to
     62 s in, after Tor had taken about 2.9 MB of the response, and the
     whole-response bound never fired. The cut follows how long Tor holds
     the stream closed to the holder, not the requester's pace: the
     holder's next write waits for room Tor gives back only as its queue
     drains. The Linux holder's run with the same probe and paces, and a
     slow-circuit run on both holders (the reader unthrottled, the
     requester's link shaped to about 5, 10 and 20 KB/s), are BA-T61's,
     below.
   - **What stops and restarts the holder's Tor** (the Tor lane, from
     the pinned Tor's source, tor 0.4.9.18, 2026-12-26; line numbers are
     that release's). Onion-service circuits run congestion control
     when it is negotiated, and with it a stream's flow control is the
     XOFF and XON cells, not the old stream window (`hs_circuit.c`
     lines 933 to 960; `sendme.c` lines 669 to 673 and 722 to 731).
     The receiving side sends both. In a fetch, that is the requester's
     Tor:
     - **XOFF.** The requester's Tor sends XOFF once it holds more than
       244,000 bytes of the stream that its reader has not taken, for
       5 ms. That figure is 500 cells of 488 bytes, the default; the
       consensus of 2026-12-26 sets no other value
       (`congestion_control_flow.c` lines 101 and 484 to 520).
     - **The hold.** On XOFF, the holder's Tor stops reading the
       holder's socket until XON (lines 329 to 330). While the XOFF is
       outstanding, the only XON is the one sent when that buffer is
       empty (line 682). The advisory-rate XONs are held back meanwhile
       (lines 666 to 667).
     - **What a hold costs a steady reader.** Each hold lasts at least
       244,000 bytes divided by the reader's pace: 48.8 s at 5,000 bytes
       a second, 24.4 s at 10,000 and 12.2 s at 20,000, plus whatever
       was in flight when the XOFF went. So a reader steadily slower
       than about 8,100 bytes a second holds the holder's socket shut
       for 30 s or more in every cycle once its Tor's buffer fills, and
       the stall rule cuts it every time.
     - **The other stops.** Two more stop the holder's Tor reading
       without an XOFF: the circuit's congestion window is full
       (resumed by the next circuit SENDME), or its cell queue reaches
       256 cells (resumed at 10) (`relay.c` lines 2360, 2453 and 3543;
       `congestion_control_common.c` lines 84 to 85 and 513 to 541).
     - **The inference, not from the source.** A reader that takes
       every byte at once never fills its Tor's buffer, so on a slow
       circuit only those two stop the holder, and each SENDME restarts
       it. This is what BA-T61's slow-circuit arms test. They sent no
       XOFF, as it says; but the holder still went 30 s without room on
       the slowest links, held on the loopback socket between the holder
       and its own Tor (BA-T61's run, below).
   - **The Linux holder and the slow circuit (BA-T61).** The same probe
     on a Linux holder, at the same paces. Then, on both holders, the
     reader unthrottled and the requester's link shaped to 5,000,
     10,000 and 20,000 bytes a second, with each requester Tor's XOFF
     and XON recorded. Registered in `BENCHMARK_ALIGNMENT.md` before the
     run. **Run 2026-12-26
     ([`serve_pace_linux_slow_circuit_20261226.md`](../benchmarks/serve_pace_linux_slow_circuit_20261226.md)):**
     - **The paced reader.** The Linux holder was whole 12, 12, 10, 5
       and 0 of 12 from unthrottled down to 5,000 bytes a second, the
       rest cut by the stall rule but for four at 5,000 that the
       client's own 600 s bound ended. At 20,000 and 10,000 that is
       BA-T60's Windows count exactly, and the Windows holder on the same
       relay was whole 12, 12, 10, 6 and 0. On both holders every cut
       can be given a fetch of its own on which the requester's Tor
       began an XOFF 27 to 31 s before it.
     - **The slow circuit.** The reader took every byte, and no
       requester Tor sent an XOFF. At 20,000 bytes a second both holders
       were whole (one Windows fetch ended by the client's bound on a
       circuit that stopped). At 10,000 the Linux holder was whole 12 of
       12 and the Windows holder 7, with 3 cut by the stall rule and 2
       circuits destroyed; two cuts fell on the link that carried least
       and the third on a circuit later destroyed. At
       5,000, where no fetch can be whole inside the client's 600 s, the
       stall rule cut 19 of 24 on the two holders and the
       whole-response bound 3; the holder's side ended 17 of those
       streams before 600 s.
     - **What held the holder there** (one Linux fetch, sampled; not
       counted). Tor read its side in bursts of 32 cells' payload, up to
       15 s apart, and the holder's loopback socket to it was
       acknowledged in steps of 94,336 bytes, about 20 s apart at
       5,000 bytes a second, each found at the holder's next probe of a
       closed window; the cut came 29.7 s after the last step.
   - **The stall rule's working floor through Tor (BA-T62).** Rick,
     2026-12-26: one more arm, the requester's link at 7,000 bytes a
     second, the reader unthrottled, on both holders, 12 fetches each.
     It records whether fetches that could finish inside 600 s are cut,
     and the stall rule's working floor through Tor is stated from it.
     Registered in `BENCHMARK_ALIGNMENT.md` before the run. **Run
     2026-12-26
     ([`serve_pace_slow_circuit_7000_20261226.md`](../benchmarks/serve_pace_slow_circuit_7000_20261226.md)):**
     whole 10 of 12 on each holder, with no XOFF sent and no circuit
     destroyed. The floor stands on one stall cut on each holder of a
     fetch that stayed up and could have finished inside 600 s. A
     second Linux cut is a stall cut by the join: the circuit stopped
     delivering before the holder's cut and the client's own 30 s bound
     closed it, and the floor does not rest on it. The fourth cut could
     not finish inside 600 s. So the stall rule's working floor through
     Tor lies above 7,000 bytes a second of link on both systems. At
     10,000, as `RQP-Q3` read BA-T61, no circuit that stayed up on a
     full link was cut, so on that reading the floor is at or below
     10,000.
   - **The staked persona, on alpha.14's testnet.** A staked Windows
     persona, both totals read through `staking_info`'s `serving_cuts`
     (§3.6). It follows the pre-flight's first item and does not hold it. Alpha.13's
     testnet cannot carry it: the code that has the totals is on another
     genesis since 2026-12-23, so its wallet does not find an alpha.13
     node at all, and consensus has moved since the tag (the
     complete-tree bond, `ABS-D1`; the post shapes, `SL-D13`), so its
     stake would be refused there.

   The item replaces the alpha.13 record, which has nothing to give
   (Rick, 2026-12-25): no host logged a fetch or a challenge, and the
   Windows host's persona's stake expired on 2026-12-22. The cut stands
   on the 213.8 s measured over Windows TCP loopback
   (`SERVE_TARGET_SOCKET.md` §2) until the first run is in. The endpoint
   counts the connections its stall rule ends, and those its
   whole-response bound ends, with no per-request structure (invariant
   5, §3.6), and each run records both totals before and after each
   pace, beside what the requester saw (Rick, 2026-12-25). They are one
   host's: a serving restart between two reads starts them again at
   zero, so each run checks that the host did not restart.
2. **The acknowledgement's journey.** Through a real Tor onion circuit,
   on Linux, macOS and Windows: the time from a client's one-byte write
   to the holder's read of it, while the circuit carries a response the
   other way, with the client reading at 5,000 bytes a second and at
   full speed. Enough circuits that one slow one cannot void the run.
   The step and the bound are checked against the slowest.
3. **What the window costs.** Whole-shard fetches through Tor with and
   without a 512 KiB window, to see what the window does to an honest
   fast fetch.
4. **A single byte is not held back.** That the client's byte leaves at
   once. The Tor lane's reading, not checked against the pinned source:
   Tor packages a lone byte as its own cell within milliseconds, and the
   delay to look for is the client's own socket holding a small write
   back (Nagle's algorithm, tens to hundreds of milliseconds). The
   client's SOCKS socket does not set no-delay today; the build sets it,
   and this item measures with and without.
5. **Both ends can read and write at once.** The client holds one
   unsplit stream; confirm the shape that writes the acknowledgement
   between reads without a second task. The endpoint must read
   acknowledgements while a write is waiting for room, over TCP and
   over the Unix socket.
6. **No room means unread bytes.** With a requester that reads and
   acknowledges honestly at 5,000 bytes a second and at full speed, on
   each system and each local transport: the longest time a write finds
   no room while less than a step is unacknowledged. §3.4's second arm
   needs it to stay far under 30 s. The same runs record the bytes
   written and not acknowledged at each moment the rule would cut, so
   the record shows whether the window or Tor's own flow control is the
   bound at each pace. The Tor lane expects the window to bind at slow
   paces.
7. **A new client against today's endpoint.** §3.7 now says it loses
   the end of the response, from the close probe's late-byte rows, which
   used a Python server and client. Run the two programs against each
   other and confirm it, at the floor pace and at full speed.
8. **The end of a response, on Windows.** The close probe ran through
   Tor on Linux, where the late byte costs the requester its unread
   tail, and on macOS, where it costs nothing. Windows, where a reset
   may also drop bytes Tor delivered to the requester, runs on the
   estate's Windows host through the pinned Tor.
9. **The self-probe.** The persona's own reachability probe is a
   request on this route; confirm its response is shorter than one step,
   so it owes no acknowledgement.
10. **The route's freeze.** `ARCHIVAL_SERVING_ROUTE.md`'s freeze clock is
   read against the tree as it stands, and the reopening is written
   there.
11. **The tests that pin today's bytes.** The list of tests that fix the
   client's bytes and the endpoint's reading, each marked as kept,
   extended or replaced.

---

## 9. What this round did not find

- Any existing acknowledgement, credit or window on a wire in the tree
  that this could reuse.
- A registry of route versions that a change to this route must bump.
  The persisted-format rule does not cover the route.
- A measured basis for 512 KiB or for 64 KiB. Both are stated as
  unmeasured above; 64 KiB is an Assumption (`RQP-Q4`).
- A way for old clients and new holders to work together without a
  mark on the wire.

Two sets of rulings in this document were given in session and are
quoted from it: the frame in §0.2 (2026-12-24, amended on this round's
review) and the questions in §6 (2026-12-25).
