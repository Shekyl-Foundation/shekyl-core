# The session as an owner: Round 0 (`LO-`)

**Status:** OPEN. `LO-1` (places) and `LO-2` (how a reply finds its asker)
are ruled (Rick, 2026-12-26). `LO-3` to `LO-9` are proposed. No code is
written until they are ruled.

**Read at:** dev `5f4c56be14`. Every `path:N` is at that commit, relative to
`rust/` unless it names another root.

**Identifiers:** `LO-F*` findings, `LO-1` to `LO-9` the nine answers the
brief asks for, `LO-Q*` the questions put to Rick. Registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2.

**Decision authority:** this document records rulings; Rick rules.

## 1. What is ruled (Rick, 2026-12-26)

The session's link state sits in a `Mutex` that the session's task and every
`SessionHandle` write, which fails `OW-R1`
([`OWNERSHIP_ROUND.md`](OWNERSHIP_ROUND.md)). Ruled:

- the session's task alone owns the link state;
- a `SessionHandle` sends it messages;
- no lock wraps the link state, and no handle touches it;
- owners are told, they do not ask (`RV-5`,
  [`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md)): `has_room`, `done` and
  `windows_left` go;
- its own pull request; no wire byte changes.

The build pull request also adds the session to `OWNERSHIP_ROUND.md` §2 and
as a package, and registers package D there (the link budget and the socket
table, no build). Those edits are not in this round's pull request.

## 2. The code today

- **The state.** `Link` holds `state: Mutex<LinkState>`, `rearm: Notify` and
  the queue to the writer (`shekyl-p2p-session/src/link.rs:147-153`).
  `LinkState` holds the receive side, the caps in force, the last id, the
  send scheduler, the time the session started and the upload limiter's
  state (`link.rs:183`). The module's own doc says it: "The session's task
  reads through it and every `SessionHandle` sends through it, under one
  lock" (`link.rs:7-11`).
- **Who takes the lock.** The session's task, at `session.rs:314`, `:360`,
  `:396`, `:447`, `:565`, `:575` and `:840`. Every `SessionHandle` call, from
  the relay actor, chain sync's owner, the pool owner's thread (a transaction
  batch's lease) and spawned tasks. The harness probe, at nine sites with no
  task.

### Findings

- **LO-F1. The link state has many writers.** Above.
- **LO-F2. Three drops write shared state from the owner's task.** A place
  dropped unspent and a charge released write atomics (`Place::drop`,
  `Charge::drop`). A lease dropped (`Taken::drop`) resumes the receiver
  under the link lock (`owners.rs:91`), from whichever thread
  dropped it, the pool owner's included.
- **LO-F3. The task does not serve its handles at its two waits**
  (`session.rs:410`, `:461`). At the first, it waits for the read permit
  while an owner holds a delivered message.
- **LO-F4. A window is cut when nothing takes it.** `LinkState::window`
  checks the queue for room, cuts the window and advances the message, then
  pushes; a queue closed in between leaves the cut standing
  (`link.rs:577-593`). `Sender::cell_taken` and `window_taken` can be called
  when nothing was taken (`link.rs:508`, `:549`, `:552`, `:589`).
- **LO-F5. A request is bounded twice, and the two bounds disagree.** The
  scheduler gives every command this node starts `PLACES_A_COMMAND` (2)
  places (`shekyl-link/src/table.rs:86`). The request table gives each
  request command its in-flight figure
  (`shekyl-levin/src/link_commands.rs:133-150`). Bundle bodies (2016) may
  have 4 awaiting replies and only 2 send places; 1001, 1002, 2010 and 2013
  have 1 awaiting and 2 send places, the second never usable, because the
  table refuses the second request first.
- **LO-F6. A request is registered by four calls that can each fail**
  (`handle.rs:690-713`): the cap, the id, the table (`NotARequest`,
  `IdInUse`, `Full`, `shekyl-link/src/receive.rs:515-525`), then the
  scheduler. A refusal at the last step withdraws the entitlement and
  unmints the id.
- **LO-F7. Chain sync matches replies by the wire id.** Its `Asks` map
  (`shekyl-chain-sync-runtime/src/owner.rs:663`) holds what each request
  was, under the `RequestId` the session gave it. The relay's refill holds
  its round's `RequestId` (`shekyl-relay/src/owner/actor/refill.rs:41-47`).

## 3. The nine answers

### LO-1. Places — **ruled, 2026-12-26**

Rick: a request's place is its entitlement and returns with the answer. The
send scheduler's room for each request command equals that command's
in-flight figure, asserted at compile time. A notice's place returns when
its last cell is cut, and it is a different type from a request's.

**The places, by type.**

| Type | Who holds it | Spent by | Returns |
| --- | --- | --- | --- |
| `NoticePlace` | the owner of a notice command | handing a notice over | when its last cell is cut |
| `RequestPlace` | the owner of a request command | handing a request over | with the answer, or when the session ends |
| `ReplyPlace` | the owner a peer's request is delivered to (in `Asked`) | the answer | when the answer's last cell is cut |

A place names its session and its command. Only the session mints one, and
a place has no effect when dropped: the session keeps the count, and the
owner keeps none (`WIRE_SIZE_SYSTEM.md:88`, "the owners keep no counts of
their own", stays true).

**Each command this node starts has one owner.**

| Owner | Commands |
| --- | --- |
| The session | 1001, 1002 |
| The relay actor | 2002, 2010, 2019 |
| Chain sync | 2008, 2009, 2011, 2013, 2015, 2016 |

Chain sync's spawned tasks (`shekyl-chain-sync-runtime/src/owner.rs:1542`,
`:1913`, `:2468`, `:2635`) report to its owner through the owner's own
inputs; only the owner sends to a session. A carried 2019 spends both of
2019's places, so it starts only when 2019 is idle and nothing else of 2019
starts while it is out. That keeps today's rule that `carry` refuses while a
2019 is held.

**SEND_ROOM, restated.** Today it is 34: two places for each of the 11
commands this node starts, and one for each of the 12 replies it may owe.
The figure in my report of 2026-12-26 ("adds two places") was wrong: the
ruling's room lowers it.

| Command | Kind | Places today | Places ruled |
| --- | --- | --- | --- |
| 1001 | request | 2 | 1 |
| 1002 | request | 2 | 1 |
| 2002 | notice | 2 | 2 |
| 2008 | notice | 2 | 2 |
| 2009 | request | 2 | 2 |
| 2010 | request | 2 | 1 |
| 2011 | request | 2 | 2 |
| 2013 | request | 2 | 1 |
| 2015 | notice | 2 | 2 |
| 2016 | request | 2 | 4 |
| 2019 | notice | 2 | 2 |
| Replies owed | | 12 | 12 |
| **SEND_ROOM** | | **34** | **32** |

So `SEND_ROOM = PLACES_A_NOTICE × notices + 2 × (REQUEST_TABLE_CAPACITY + 1)`:
four notices at two places, the twelve requests this node may have awaiting
(the handshake's one with the table's eleven), and the twelve replies it may
owe. `PLACES_A_COMMAND` becomes `PLACES_A_NOTICE`, kept at 2: one open, one
waiting. Asserted at compile time, beside today's assertion (`link.rs:85-87`):
for every request row of `LINK_COMMANDS`, its started room equals its
in-flight figure; and `SEND_ROOM` equals the sum above. The assertion that the
session's own 1002 has a place (`link.rs:92`) becomes
`REQUESTS_IN_FLIGHT_TIMED_SYNC >= 1`.

A peer still admits one unfinished message a command. Of 2016's four, one
is open on the wire and up to three wait in the scheduler behind it, in the
order they were handed over. Each is one 2016 request, at most 16,020 bytes.

**The send bound, in bytes, restated.** `CapsInForce::started_bound` counts
each notice at its cap twice and each request at its cap times its in-flight
figure:

- requests: 1,415 (1001) + 1,415 (1002) + 2 × 2,536 (2009) + 969,846 (2010)
  + 2 × 2,391 (2011) + 65,494 (2013) + 4 × 16,020 (2016) = **1,112,104**
  bytes, against 2,118,234 today;
- notices: 2 × (1,000,024 (2002) + 148,632 (2019)) = 2,297,312 bytes, plus
  2 × (the cap in force of 2008 + that of 2015), which follow the tip;
- each owed reply at its cap, as today.

So the bound falls by 1,006,130 bytes, most of it 2010's second place. The
code that changes: `CommandTable::send_room`, `rooms` and
`CapsInForce::started_bound` (`shekyl-link/src/table.rs`), the two
assertions above, and `shekyl-link`'s sender fuzz target, which asserts
`PLACES_A_COMMAND` per command (`fuzz/fuzz_targets/fuzz_sender.rs:272`).

**What the type removes.** A request that holds a `RequestPlace` has room in
the table and in the scheduler. `Full` and `IdInUse` cannot be written, and
nor can `Full { held: 0 }` (`link.rs:352`) or `PastTable { owed: 0 }`
(`link.rs:440`).

### LO-2. How a reply finds its asker — **ruled, 2026-12-26**

Rick: the asker's key is kept in the reply's entry in the request table. It
is a type; the link layer never reads it, and it never goes on the wire.
Chain sync's `Asks` map goes, or I say what still needs it. When a session
ends, its keys and places end with it, and the owner hears that once.

**The mechanism.**

- **In `shekyl-link`.** The receive side's request table is generic over the
  key: `Receiver<K>`. Each awaited entry holds the `K` it was registered
  with, beside `Awaited`, and the reply's delivery returns it. The link
  layer has `K` only as a type parameter. It never reads one, and no cell
  carries one. The receive fuzz target is instantiated with a plain number.
- **In the session layer.** It defines the key as
  `Ask<S, R> { Own(OwnAsk), Sync(S), Relay(R) }`: the session's own 1002,
  and one arm for each owner that asks. `S` and `R` are associated types of
  the owner traits, `SyncOwner::Ask` and `RelayOwner::Ask`. So the session
  layer stops holding its owners as `Arc<dyn SyncOwner>` and becomes generic
  over the two owner types. The composition (`shekyl-node`) and the harness
  name them. The session layer never reads an `S` or an `R`; it hands each
  back to its owner with the reply.
- **Chain sync's key is today's `Out`:** the model's id for a 2011 or 2013,
  the block a 2009 asked about, a 2016's block and references. The `Asks`
  map goes whole: it is touched at three sites (`owner.rs:1389`, `:1709`,
  `:1725`), and each is replaced by the key the reply brings. A 2016's
  references are bounded by the request's cap, so the key in session memory
  is bounded too. `transit` and `serving` stay: they time requests and hold
  leases, and do not match replies.
- **The relay's key is its refill round.** The relay mints a round number
  when it asks. An answer whose round is not the open one is a round it
  gave up, and the batch is dropped with no fault to the peer, as now
  (`owners.rs:283`).
- **Each key and each place ends exactly once.** The answer returns the key.
  When a session ends, every key and place on it ends with it, and the
  owner hears that once: the session's `on_closed` call, which every owner
  already has. A hand-over to a session that has ended is taken and dropped
  with no answer. The owner voids it with the rest when it hears the end.
  So no send returns a refusal, and an owner has one path for everything it
  holds on a session.

**The one handler.** On the session's task: settle the cap, mint the id,
register the entitlement with the key, put the request in the scheduler, and
pump. A cell can leave only when the pump runs, so the entitlement is always
registered first. `unmint` goes, because nothing after the id can fail.

**Who owns the count of a session's requests (rule 48).** Once places exist,
the places an owner holds are its count of what it may send. Chain sync's
model has its own: the header place it frees on a refusal
(`drop_unsent_header`, `drop_unsent_body`, `shekyl-chain-sync/src/model.rs:694`,
`:715`), and `AWAITING_PER_SESSION`, which 2016's in-flight figure is defined
from. The model's account of a request's place goes: the planner is handed
the places, and a send cannot be refused, so there is nothing to drop
unsent. `AWAITING_PER_SESSION` stays a constant. The build reads whether
`awaiting.rs`'s per-session count is the same fact as 2016's places. If it
is, the places own it and the count goes.

### LO-3. The inbox — proposed

Every message to the session spends or returns a token, so each kind's depth
is a constant:

| Kind | Bound |
| --- | --- |
| A hand-over (notice or request) | the places owners hold: 18 |
| An answer | the reply places owed: 12 |
| A window | the session's one window token, which the relay holds: 1 |
| A lease's end | the session's one read lease: 1 |
| A carried 2019 given up | within 2019's places, counted above |
| The pacing's drop of a held notice | within that notice's places, counted above |

The inbox is a channel built at that capacity, 32, stated beside
`SEND_ROOM` with a compile-time assertion. A sender holding a token cannot
find it full. Two ends do not travel through it:

- **A close** is the existing latch, where the first cause stands. A
  request dropped unanswered closes its session through it, as now
  (`handle.rs:404-427`).
- **The session's own sends** (1001, 1002, and an answer the relay's port
  makes on the session's task) call the handler directly.

### LO-4. No wait cycle — proposed

- A handle's send never waits: the inbox has room for every token.
- The session never waits on an owner. Every event it sends an owner is a
  send bounded by the tokens that owner holds on it.
- The task serves its inbox at both waits (`session.rs:410`, `:461`). At the
  first, while an owner holds a delivered message, hand-overs and answers
  are still served.

One residue remains until package 8: the relay's port runs on the session's
task through `dispatch` (for example the 2018 reply, `port.rs:336-346`) and
takes the relay's `Held` and `Doors` locks there. Package 8 removes it.

### LO-5. The carrier — proposed

- At its tick, the relay spends the session's window token.
- If the writer has reported a window taken, the session cuts one and hands
  it over. If not, the window is refused: the carried message stays where
  it was, the same window is next, and the token comes back with the
  outcome "not taken". A refused dummy still spends its tick, as today.
- When a carried message's last cell is cut, the event "finished" carries
  the time of that cut. The relay draws the embargo at that time, not when
  it hears the event (`shekyl-relay/src/graph/embargo.rs:397`).
- A tick that comes while the token is out counts as a refused window. That
  needs the session silent for a whole tick, at least 3.3 s.

`windows_left` and `done` go: the relay hears "finished" or "not taken".

### LO-6. A session that has ended — proposed

As `LO-2`: a hand-over is taken and dropped, its places and keys end with
the session, and the owner hears it once, by `on_closed`.

### LO-7. The writer's acknowledgement — proposed

The writer reports each cell or window it took. The report is a token of
its lane (`Took<Paced>`, `Took<Window>`), carrying the upload limiter's
state, and only the queue's pop makes one. `cell_taken` and `window_taken`
take it, so neither can be called when nothing was taken, and the room
checks before them go. That closes `LO-F4`. The queue is empty when the
session starts, so its constructor gives the session one report of each
lane; after that, each one comes from a pop.

### LO-8. The byte queue — proposed: it stays

The byte queue between the session and its writer is already the channel
between them. After the change it has one producer, the session's task;
today handles push into it under the link lock. It has one consumer, the
writer, and each lane holds one cell or one window. It passes `OW-R1`:

- only its own state runs under its lock: no I/O, no `.await`;
- every wake is rung inside the same call that changes that state, so no
  caller has to remember one.

Its close stays a latch either end may set, because the writer must stop
even while the session is busy.

### LO-9. Adversaries — proposed

- **A peer that fills the table.** The session still closes when a peer asks
  past the table. Unchanged.
- **A peer that stops reading.** No reports reach the session, so it cuts
  nothing more. No places come back, so owners hand it nothing more. The
  inbox stays within its capacity. The reply deadline and the write stall
  end the session, as now.
- **A peer that opens many sessions.** Each session is one task and one
  inbox at capacity 32. A message in an inbox points to a shared body. The
  socket table's ceilings bound the sessions.
- **A peer that times this node's answers.** Each answer gains the session
  task's wake time, which the delay figures (§5) show. The pace decides
  when cells leave and in what order they are cut, so the inbox's order
  shows only as that latency.

## 4. The types that go with it

- A request is its own type, separate from a command this node starts, so
  `NotARequest` cannot be written.
- The handler alone mints ids, so `IdInUse` goes.
- Places make `Full { held: 0 }` and `PastTable { owed: 0 }` unwritable, and
  `unmint` goes (`LO-1`, `LO-2`).
- `decode` returns the bytes left over, not a count
  (`shekyl-link/src/cell.rs:564`). Its callers stop re-slicing.

## 5. Delay

Delay is the main risk. Read on the code as it is now, before the build's
first commit, and again after:

- hand-over to first cell cut, and the carrier's tick to the window's cut
  (carrier jitter is shape as well as latency), on an idle node and a busy
  one (initial sync plus relay load), on the dev box and the floor device (a
  Raspberry Pi 4), in a measurement build;
- `BA-T58`'s one-hop block rows. `BA-T58` is registered, not built, so
  "repeat" means: the time per hop of a block announcement on the fleet, on
  the before build and the after build.

Rick judges the figures.

## 6. Open questions

- **LO-Q1. When does a waiting request's reply deadline start?** Today it
  starts when the request is registered (`receive.rs:527-536`). With 2016's
  four places, a fourth request can wait behind three in this node's own
  scheduler, which is this node's wait, not the peer's. Proposed: arm the
  deadline when the request's last cell is cut. The entitlement is still
  registered before the first cell can leave.

## 7. Also changing

- **The harness probe** locks the link state at nine sites with no task. It
  becomes the owner of the same core the task drives and calls its handlers
  directly.
- **The documents this makes false**, corrected in the build pull request:
  - [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §8: "Places" (two places
    a command), "A refusal" (a message with no place is refused to its
    caller) and "Held by type" (a place returns when dropped unspent);
  - [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md): the send bound's
    `PLACES_A_COMMAND` (2) a command, and the bound in bytes;
  - [`P2P_3_REMNANT_CUTOVER_BRIEF.md`](P2P_3_REMNANT_CUTOVER_BRIEF.md) §7.3:
    `SessionHandle`'s `SendRefused::Full`;
  - the link state's rustdoc (`link.rs:7-27`).

  Neither design document describes the link-state lock itself; only the
  rustdoc does.

## 8. Not read

- The dialer test rig's and the p2p harness's uses of `RequestId`, beyond
  their count.
- Whether `awaiting.rs`'s per-session count is the same fact as 2016's
  places (`LO-2`).
