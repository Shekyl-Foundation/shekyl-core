# Link layer: cell layout and receive-state table (draft 4, 2026-12-22)

**Status: OPEN — draft 4 (2026-12-22): the share is every startable command's cap and no longer a check, K counts every startable command, the deadlines are read at an N-th of the link's rate, and the lease (Rick, 2026-12-22). Amended 2026-12-24: a message's last cell may carry padding, which the receiver drops (§5, transition 12). Amended 2026-12-26 (Rick, [`SESSION_OWNER_ROUND.md`](SESSION_OWNER_ROUND.md)): places are typed by command and a request's place is its entitlement (§8); a reply's deadline runs from its request's last cell (transitions 9, 10 and 14). Amended 2027-01-01 (Rick, `BA-T58`): the send pace is removed (§8).** The cell codec (slice 1, as of 2026-12-07, #1654; [`LINK_LAYER_SLICE_1_BRIEF.md`](LINK_LAYER_SLICE_1_BRIEF.md)) and the receive side of §4 and §5 (slice 2, as of 2026-12-21) are built in `rust/shekyl-link`. The session reads and sends through both (slice 3, as of 2026-12-23). The send scheduler of §8 is built there too (slice 4, as of 2026-12-24). Every measured figure is provisional. It implements rulings `WSZ-0` to `WSZ-7` of [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md) with their amendments and adds nothing to them. Draft 1 (2026-11-21) left eight points open; Rick ruled them on 2026-12-06 (§6). Read at dev `736a8eacc3`; the file and line citations are at that commit.

Order of work is ruled (`WSZ-8`, Rick, 2026-11-21): #1489 lands as the interim bound; this design goes to the repo as a draft PR; the build follows in slices with provisional figures; the texture run on alpha.12 is the "before" reading; CPU and platform tests set the measured figures; the texture run is repeated on the new wire; the Noise flip is done (alpha.13; Rick, 2026-11-23), and its fleet rehearsal follows on the final wire.

## 1. What it replaces

- Levin's 29-byte header on every frame: an 8-byte signature, an 8-byte length, a response flag, command, return code, flag word and version (`BucketHead`). Its codec is deleted (`WSZ-8` step 3); the frame's layout is in [`LEVIN_PROTOCOL.md`](../completed/LEVIN_PROTOCOL.md).
- The fragment mechanism: one buffer per session, no id. It is deleted with that codec.
- Both packet limits, and `SEND_QUEUE_BYTES`, which the send side's derived bound has replaced (§8).

## 2. The cell

Every cell has the same 7-byte header.

| Field | Bytes | Meaning |
| --- | --- | --- |
| `length` | 2 | The whole cell, header included. At least 7. |
| `flags` | 1 | `OPEN` (bit 0), `LAST` (bit 1), `REPLY` (bit 2), `DUMMY` (bit 3). Any other bit closes the session, and so does `DUMMY` with any other flag. |
| `id` | 4 | The message this cell belongs to. |

- **Byte order:** every multi-byte field of the link layer, here and in §3, is little-endian, as Shekyl's own formats are (the Levin header it replaces, `shekyl-wire`). The Noise record length under it is big-endian; that is the channel's field, not the link's.
- **`length` counts the header,** so no cell exceeds 65,535 bytes in all (`WSZ-1`). One cell then fits one clearnet record, whose body is also at most 65,535 (`rust/shekyl-p2p-transport/src/channel.rs:17`). The agreement comes from both using two bytes, not from one being derived from the other.
- **`OPEN`** marks a message's first cell, **`LAST`** its final one. A message in one cell has both.
- **`REPLY`** says `id` names a request the receiver sent, from the receiver's counter. Without it, `id` is from the sender's counter.
- **`DUMMY`** marks a cell whose body is discarded and never parsed. **RULED 2026-12-07 (Rick):** a dummy is `DUMMY` alone with id 0, and any other encoding carrying `DUMMY` closes the session. One meaning has one encoding, and no ignored field carries what a peer likes. Nothing sends a dummy yet, so tightening costs nothing now, and loosening later would be a wire change. The format allows a dummy; whether one is ever sent is `CBS-E3`.
- **Floor (`WSZ-7`):** a cell without `LAST` carries at least F body bytes. The body is everything after the cell header, so an `OPEN` cell's message header counts toward F. F is provisional (`NON_FINAL_BODY_FLOOR` in `rust/shekyl-link/src/cell.rs`, `docs/RELEASE_CHECKLIST.md`). The codec reports a short non-final cell; the rule that closes on it is the receive side's.
- **What a cell refuses on its own** (§5, transition 1), each a typed error of the codec (`CellRefusal`): a `length` under 7, an undefined flag bit, `DUMMY` with another flag, an `OPEN` cell whose body is under the 6-byte message header, and a dummy whose id is not 0. All but the last are refused from the first 3 bytes, before the rest arrives; the last once its id is in. A cell over 65,535 bytes cannot be written in two bytes, so a reader never meets one; a sender is refused it when it builds the header (`CellBuildError`), as it is refused every cell a reader refuses.

## 3. The message header

The body of an `OPEN` cell begins with 6 bytes, sent once per message.

| Field | Bytes | Meaning |
| --- | --- | --- |
| `command` | 2 | One of the closed command set (14 today, `rust/shekyl-levin/src/ingress.rs:153`). |
| `declared` | 4 | The payload length that follows this header, over all the message's cells. |

- **Requests need no extra field.** A request's `id` is its request id. The command table says which commands are requests and which command answers each.
- **Dropped from Levin:** the signature, the return code, the version and the response flag. The link is already authenticated where Noise is on, and the handshake carries the network's identity.

## 4. Receive states

One entry per id, per session and direction.

| State | Meaning |
| --- | --- |
| Absent | No entry. |
| Open | Admitted. Holds bytes received, `declared`, the charge and two deadlines. |

There is no third state. A message that cannot be admitted closes the session (§6, items 3, 6 and 7). A session also holds the request table (`WSZ-2`).

## 5. Transitions

Checks run in the order listed. "Close" means close the session and release every charge it holds.

**Any cell**

1. `length` under 7, an unknown flag, `DUMMY` with another flag or an id other than 0, or a body under F without `LAST`: close.
2. `DUMMY`: drop the cell. No state changes.

**`OPEN` without `REPLY` (a message the peer starts)**

3. The id is Open: close.
4. The command is unknown, or is a reply command: close.
5. `declared` exceeds the command's cap (chain-state caps supplied by the session layer): close.
6. A message of the same command is already Open: close, whether or not this cell carries `LAST`. A one-cell message does not stay Open, and it still closes the session while one of its command is unfinished (`WSZ-6`, amended 2026-12-07). K is the number of commands a peer may start once the handshake is done, whatever their caps (`WSZ-6`, amended 2026-12-22): a message that fits one cell may be cut smaller (`WSZ-1`), and is then Open like any other.
7. **Retired 2026-12-22** (Rick): the share check. Transitions 5 and 6 and the lease (§5, "Clocks") already keep what a peer has charged within the share, so no cell could fail it. The number is not reused.
8. Otherwise charge `declared`, set the total deadline and the second-cell deadline, enter Open.

**`OPEN` with `REPLY`**

9. The id is in the request table and its request's last cell has been cut: the command must be the expected reply and `declared` at most the entitled size, else close. Consume the entitlement. Lower the charge made at request time to `declared`. The deadline is the reply deadline, which runs from the instant the request's last cell was cut. Enter Open.
10. Otherwise: close. An id that is not in the table, an expired one included, entitles nothing. **Amended 2026-12-26 (Rick, `LO-Q1`):** a request's entry is *leaving* until its last cell is cut and *awaiting* after it. A reply to a leaving request closes under its own kind (`ReplyBeforeAsked`, close kind 29): the peer answered a request it could not yet hold whole.

**A cell without `OPEN`**

11. The id is Absent: close.
12. The id is Open. A cell without `LAST` that carries more bytes than the message still owes: close. A message's end is always marked. On `LAST` with fewer bytes than the message still owes: close. On `LAST` with those bytes or more: append the bytes the message owes, deliver it at exactly `declared` with its charge attached, and remove the entry. **RULED 2026-12-24 (Rick):** what follows them in that cell is padding. It is dropped, not appended, not charged and not read. The same holds for a message of one cell: an opening cell with `LAST` may carry padding after its `declared` bytes. A peer gains nothing by it: at most one cell of ignored bytes a message, bounded by the cell's own length field, and the charge is `declared` either way (§6, item 4). It is there so that a sender may make every cell one size (`WSZ-1`, amended 2026-12-24).

**Clocks** (neither runs while an owner holds the session's permit)

The session does not read while an owner holds a delivered message. **RULED 2026-12-21 (Rick):** this is an invariant with a test, because the share rests on it (§6, item 3): the share is room for the messages a peer may have open, not for messages owners still hold. A delivered message carries the session's one permit, and the reader takes the permit before it parses. `nothing_is_parsed_while_an_owner_holds_a_message` (`rust/shekyl-p2p-session/tests/sessions/dispatch.rs`) holds it.

**The lease. RULED 2026-12-22 (Rick), built with the session on cells (`WSZ-8` step 3):**
- The owner's `Taken` owns the delivered message's `Charge`. Holding the message's bytes is holding the session's one permit, and dropping either drops both. `SESSION_QUEUE_DEPTH` stays 1. The session pauses the receiver's clocks when it hands a lease out and resumes them when the lease drops; the test above is on the lease. **2026-12-26:** the lease's end reaches the session through its inbox with the instant the owner let it go, and the clocks resume from that instant. A request whose last cell the session cut before it heard the end has its reply deadline drawn again from its cut, on the clock as it ran (`a_request_cut_before_the_lease_end_is_heard_is_timed_from_its_cut`, `rust/shekyl-link/src/receive_tests.rs`).
- **The owner rule.** An owner keeps a lease only while it waits on local work: the pool judging a transaction batch, the store serving a request, a bundle judged against the tip. Otherwise it moves the bytes under its own bound and drops the lease, as the relay does with a batch while the node is behind. Each owner has a test of its rule.
- **The hold time** is reported per command in the session's metrics. It is the measurement a slot per command would be reconsidered on.

Both deadlines are fixed when the message is admitted, and no arriving byte moves either (`rust/shekyl-link/src/clock.rs`). **Amended 2026-12-22 (Rick):** a link carries at most N messages at once in one direction, N = K + R, the K commands a peer may start and the R requests this node may have awaiting replies (`REQUEST_TABLE_CAPACITY`). Open messages take byte-fair turns (`WSZ-7`), so each gets an N-th of the link's rate:
- the total deadline is `declared` × N ÷ `LINK_FLOOR_RATE`, plus the allowance;
- the second-cell deadline is N × `MAX_CELL_LEN` ÷ `LINK_FLOOR_RATE`, plus the allowance: a turn of every other open message may come first.

Only the rate and the allowance are measured ([`BENCHMARK_ALIGNMENT.md`](BENCHMARK_ALIGNMENT.md)): the allowance by `BA-T52`, with N messages open over the managed Tor, and the rate from one reading of the "after" run (`BA-T58`; Rick, 2026-12-25), sustained per-session throughput on onion sessions, from the cell walker's record. The rate is confirmed at 8 KiB/s on that reading (Rick, 2027-01-02): the lowest run read 14,191 B/s, on healthy links between two hosts, and `BA-T52` still tests slow links. The allowance is provisional until `BA-T52`; the condition both must meet is that an honest Tor peer passes (Rick, 2026-12-06). R is a protocol figure, the same on every node (Rick, 2026-12-24): each request command's capacity is the table's, and a peer that asks past one is closed (transition 17).

13. A peer-started entry passes its second-cell or total deadline: close.
14. A request's reply deadline passes before its reply has been delivered, whether the reply opened or not: close (closed on expiry). A leaving request has no reply deadline; its send deadline holds it (§8, "Deadlines").

17. A request is whole, and this node already owes as many replies of its answering command as the command table lets a peer have waiting: close, under its own kind (`RequestPastTable`, close kind 27). Otherwise the request takes one of that command's reply places as it is delivered. The place travels to the request's owner with the request (`Asked`), which spends it by answering, and it is free again when the answer's last cell is cut (§8). The session checks this where it takes a delivered message from the receiver, since the receiver does not see replies leave. A peer that waits for a reply before it asks again never reaches the close: a reply's place is free when its last cell is cut for the transport, which is before the peer can hold the reply whole.

**Release**

15. The owner drops a delivered message: release its charge.
16. The session ends: release everything.

**Before the handshake completes,** only the handshake command is admitted, at its own derived cap (`CAP_HANDSHAKE`, `rust/shekyl-levin/src/ingress.rs:121`). This replaces the 256 KiB pre-handshake limit. **Once it completes** (2026-12-22), a peer that starts the handshake again closes at its opening cell, under a cause of its own; both stand at transition 4.

**The request table** holds at most R requests awaiting replies, those whose replies have opened included (2026-12-22). Each request command has its own capacity, and R is their sum (Rick, 2026-12-22): 1002: 1; 2010: 1; 2011: 2; 2013: 1; 2016: 4; 2009: 2; so R is 11, asserted at compile time as the sum (`rust/shekyl-levin/src/link_commands.rs`). **Amended 2026-12-26 (Rick, `LO-1`, `LO-2`):** a request command's capacity is its places (§8). An owner sends a request only in a place the session gave it, and the place comes back with the answer, so no request is past its capacity and none is refused. A command with every place out takes none from another. The places an owner holds are its count, and it keeps none of its own. A 2009 with no place is not asked: the announced block is dropped, and a 2013 fetches it. The asker's key rides in the request's entry and comes back with the answer; the link layer never reads it, and no cell carries it.

## 6. Draft 1's open points — RULED 2026-12-06 (Rick)

Draft 1 left eight points open for review. Rick walked them on 2026-12-06; the record, with the reasons, is [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md), *The layout's §6 walk*.

1. **Refusal signal (`WSZ-4`).** Fell away with item 3: nothing is refused any more, so nothing is signalled (2026-12-06).
2. **Id width.** **RULED 2026-12-06:** 4 bytes. Ids never wrap in practice, so no rule has to tell an old id from a new one; 2 bytes would save under 1 % of a link's bytes and let a late reply aim at a newer request.
3. **One-cell messages and the share.** **RULED 2026-12-06:** the share is a protocol figure, not a local setting. Amends `WSZ-4`. **RULED 2026-12-21 and 2026-12-22 (Rick), what it is:**
   - **The sum.** Once the handshake is done the share is the sum of the caps in force of every command a peer may start; before, it is the handshake's cap. K lets every one of those commands be open at once, each at its cap, a one-cell command cut smaller included (`WSZ-1`), so nothing smaller holds an honest peer. Rejected: the largest message plus room for one-cell messages (2026-12-21), and the multi-cell caps plus one held one-cell message (2026-12-21, reversed 2026-12-22: two one-cell commands cut smaller pass it).
   - **Not a check (2026-12-22).** Transitions 5 and 6 and the lease keep what a peer has charged within the sum, so a cell judged against it could never fail. Transition 7 is retired. The share stays as the session's derived memory figure, the one this node's session ceiling multiplies.
   - **By rule.** It is computed from the session's caps in force, the advertised tip's floor included. So it is the same on every node at the same advertised tip, and it is neither a constant nor a setting. When a cap moves the share moves; one that shrinks under what is already charged closes nothing.
   - **Its precondition** is the lease: the session does not read while an owner holds a delivered message (§5, "Clocks").

   The table is `LINK_COMMANDS` (`rust/shekyl-levin/src/link_commands.rs`): 1002, 2002, 2008, 2009, 2010, 2011, 2013, 2015, 2016 and 2019 may be started once the handshake is done, so K is 10, and the build stops if the set moves it. 2019 is the stem notice (Rick, 2026-12-22): a stem is its own command and 2002 is the fluff notice only, so a stem the relay's carrier sends across windows stays open beside a fluff to the same peer. With R = 11, N is 21. At a tip with no archival section the share is 6,234,216 bytes; the caps of 2008 and 2015 grow it with the chain.
4. **What the charge counts.** **RULED 2026-12-06:** wire bytes, the message's `declared` length. Decoding's extra memory is a derived upper-bound multiple per command, with a test that decodes each command's largest legal message; the multiple sets node-wide memory, never the share.
5. **Discarding and K.** Closed by item 3 (2026-12-06); items 6 and 7 then deleted Discarding.
6. **A reply whose deadline passes mid-flight.** **RULED 2026-12-06:** the session closes (transition 14), as a missed deadline on a message the peer started does (transition 13). Amends `WSZ-5`.
7. **The expired list.** **RULED 2026-12-06:** deleted, with Discarding. A reply to an id not in the request table closes (transition 10).
8. **A full pool marks this node's own sends (`WSZ-4`).** **RULED 2026-11-28:** "drop the shared pool". Each session's share is its own bound; nothing shared across sessions refuses anyone, and this node's own traffic has no priority over a peer's.

## 7. Types, not bare integers

A bare `u64` cap compared with `min`, with `u64::MAX` standing for "no cap", is the C++ shape. The link layer does not use it:

- `Declared`, `Cap` and `Charge` are distinct types. A `Declared` becomes a `Charge` only through admission, which takes the command's `Cap`.
- No value means "unlimited". Every command has a `Cap`; a chain-state cap is supplied, never defaulted.
- A delivered message owns its `Charge`, and dropping it is the release (rule 118), so a charge cannot be leaked or released twice. `Charge` is not `Clone`, and only admission makes one.

## 8. The send side

Built in `rust/shekyl-link` (`sender.rs`, `send_cell.rs`) and driven by the session (`rust/shekyl-p2p-session/src/link.rs`), as of 2026-12-24; amended 2027-01-01 (Rick, `BA-T58`): the pace is removed. It implements `WSZ-7` with its 2026-12-24 and 2027-01-01 amendments. Everything here is this node's policy as a sender; none of it is a wire rule, and §4 and §5 hold a peer to none of it.

**What the scheduler is given.** A message reaches the `Sender` as an `Outgoing`: an id, whether it is a reply, the six header bytes and the payload. The scheduler writes the header and never reads it, so what a message is cannot move when its cells leave. It does no I/O and reads no clock; the session passes it the time.

**One cell size.** Every cell is `SEND_CELL_LEN` bytes with its header (1,024, provisional). The opening cell carries the message header inside that length. A message's last cell is padded up to it with bytes the receiver drops (§5, transition 12). A dummy cell is the same length.

**Turns.** Open messages take turns, one cell each, and a new message joins the round at its end. Cells are one size, so the turns are byte-fair.

**No pace (amended 2027-01-01, Rick, `BA-T58`).** A cell leaves when the socket takes it: the scheduler gives the next cell in its turn whenever the connector's cell lane has room, and while the transport can take a cell nothing waits. `START_RATE`, `DOUBLING`, `A_MAX`, the backlog's age and the sender's due time are deleted. There is no jitter. The one-cell size and the turns stay.

**Places. Amended 2026-12-26 (Rick, `LO-1`).** The peer admits one unfinished message a command (transition 6), so the session gives each notice this node starts `PLACES_A_NOTICE` (2) places: one message open, and one waiting, which joins the round when the first has left. Each request command has as many places as its in-flight figure: a request's place is its entitlement, and returns with the answer. Each reply command has as many places as a peer may have requests awaiting it. `SEND_ROOM` is their sum, counted from `LINK_COMMANDS`, and is all the scheduler holds; that each request command's room is its in-flight figure is asserted when the crate is built. A second message of a command waits behind the first: of 2016's four, one is open on the wire and up to three wait in the order they were handed over.

A place is typed by its command and carries its session: `NoticePlace` for a notice, `RequestPlace` for a request, and the reply place inside `Asked`. A message of another command, or one on another session, cannot be written with it. Only the session mints one, when the session is established, and hands each owner the places for its commands (the session keeps 1001 and 1002). An owner sends with a place and keeps no count beside the places it holds. A notice's place comes back when its last cell is cut, a request's with its answer, and a reply place is spent by the answer.

**What that holds, in bytes.** `SEND_ROOM` is 32 messages (34 before 2026-12-26): two places for each of the four notices this node starts, one for each of the 12 requests it may have awaiting (the handshake's one and the table's eleven), and 12 replies. The bytes are a function of the caps in force, as the receive share is, and every message is held to its cap at hand-over (`WSZ-7`): two caps follow the advertised tip, and a body reply is held to what the serving rule allows it. At a tip whose sections are empty the started places hold at most 11,465,132 bytes: each notice at its cap twice over, and each request at its cap times its in-flight figure. The replies hold at most 1,415 for a handshake and for a timed sync, 2 × 4,027,829 for two compact blocks, 1,000,027 for a pool batch, 2 × 2,166,784 for two header replies, and one bodies reply within `BODIES_RESPONSE_BYTES`, 8 MiB, or one block when a single block is larger; four bundle-body replies are each within what their request entitled. Without the bundle bodies that is 33,245,823 bytes a session, on the floor device as on any other: the bound is a count of messages at their caps and reads no memory figure. It is reached only when every owner has every place it holds spent at once on one session whose peer reads nothing, and such a session closes at the first send deadline. `SEND_QUEUE_BYTES`, which it replaces, was 100 MB a session.

**Nothing is refused for room (amended 2026-12-26, Rick, `LO-1`, `LO-2`).** A send needs a place, so a message with no place cannot be handed over, and a hand-over is never refused for room. An owner with no place for a command holds the message back or drops it. A notice over the cap in force for its command at hand-over (2008 and 2015 follow the tip) comes back to its owner with its place marked "not taken", and the session stays open. A request's payload is held to its cap when the owner builds it, before any place is spent. A reply over its cap closes the session, since its request can no longer be answered. A hand-over on a session that has ended is taken and dropped with no answer: its places and keys ended with the session, and its owner hears that once, when the session closes.

**Held by type (Rick, 2026-12-24; amended 2026-12-26).** No calling order or count in the send path is held by a run-time panic. The scheduler makes every place once, when the session opens (`Sender::open`, by class: a command's started messages, or its replies), and they circulate; handing a message over spends one and cannot be refused. A request's reply place is taken when the request is delivered and travels with the request to its owner (`Asked`), which spends it by replying. A place dropped unspent on a live session closes the session as this node's own close, as an `Asked` dropped unanswered and a carried message dropped unfinished do: the peer's request can no longer be answered, or the message can no longer end, so the session ends there and not at the peer's deadline. On a closed session the drop does nothing. The transport's acknowledgement is a token (`Took`, one for each lane, `LO-7`): the sender makes one for each lane when it is made, a cut unit carries it to the connector's queue, and only the queue, which holds the key the sender made with itself, takes it out again once the writer has taken the unit. `Sender::cell_taken` and `Sender::window_taken` take it, so neither can be called when nothing was taken. A reply command whose size its request fixed takes that bound as an argument (`Under::Bound`), and a command's fixed or tip cap is named in a constant checked when the crate is built.

**Deadlines.** Each message has the total deadline a receiver would hold it to (§5, "Clocks"; `total_deadline`), from the instant it can first send: hand-over, or the instant the message it waited behind has left. A message has left when this node's transport has taken its last cell. One that has not left by its deadline closes the session as `SendStalled` (close kind 26). The clock stops while the connector's writer waits on this node's own upload limiter, and for nothing else.

**Windows.** The stem carrier sends by windows. A window is `WINDOW_CELLS` (20) cells in one piece, `WINDOW_LEN` bytes: the next cells of the carried stem notice and dummy cells for the rest, or all dummies. It leaves at the carrier's tick, outside the turns. A carried message holds both of 2019's places, so it starts only when 2019 is idle and nothing else of 2019 starts while it is out; its deadline runs like any other's, and a window of dummies has none. **Amended 2026-12-26 (Rick, `LO-5`):** the relay spends the session's one window token at each tick. When the writer has reported the last window taken the session cuts one; otherwise the window is refused, the carried message stays where it was, and the token comes back "not taken". A stem's verdict is the session's: "finished", with the instant its last cell was cut, from which the relay draws the embargo, or "not sent" when the session ends first or the relay gives the stem up. A plain stem has the same verdict. The carrier's own window length is checked against `WINDOW_LEN` at compile time (`Window::new`), and a stem notice at its cap takes 8 windows, which is the carrier's `MAX_FRAGMENTS`, also by constant assertion.

**The connector's queue.** Behind the scheduler the connector holds one cell and one window for a session (`CONNECTOR_QUEUE`), the same on every session whether or not a carrier runs on it. The scheduler gives a cell only when the queue has room for it. A push that does not fit is refused and closes nothing. A closed queue is cut nothing (2026-12-26): once the writer has stopped, no cell or window is cut for it, so no message on it is reported finished.

## 9. What is not here

- Levin's deletion (the bucket reader and the seam harness on it), after the session on cells.
- Filler on a quiet link (`CBS-E3`), and the measured confirmation of the scheduler's three figures (§8).
- The measured figures: F, the piece size, and the link's floor rate and allowance the deadlines are read at. The share and N are not among them (§5, "Clocks"; §6, item 3).
- The memory multiple of decoding, one per command (§6, item 4).
