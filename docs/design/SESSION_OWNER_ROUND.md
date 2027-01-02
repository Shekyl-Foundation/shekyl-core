# The session as an owner: Round 0 (`LO-`)

**Status:** RULED. Rick ruled `LO-1` (places) and `LO-2` (how a reply finds
its asker) on 2026-12-26, then `LO-3` to `LO-9` with changes and `LO-Q1` the
same day, read against `0ca580b220`. Each answer below states the ruling.
Built in #2088. **Amended 2027-01-01 (`BA-T58`):** the pace is removed (Rick, 2027-01-01), and the stem carrier is deleted, and with it the window token, the give-up, the window lane of `Took` and `SESSION_INBOX`'s two carrier slots (31 to 29).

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

The build adds the session to `OWNERSHIP_ROUND.md` §2 and as a package, and
registers package D there (the link budget and the socket table, no build).

## 2. The code today

- **The state.** `Link` holds `state: Mutex<LinkState>`, `rearm: Notify` and
  the queue to the writer (`shekyl-p2p-session/src/link.rs:143-149`).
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

**A place is what an owner sends with** (Rick, 2026-12-26). It is typed by
its command and carries its session, so a message of another command, or a
send on another session, cannot be written. Only the session mints one. A
place dropped unspent on a live session closes the session as this node's
own close, as an `Asked` dropped unanswered does; on a closed session the
drop does nothing. The session keeps the count, and the owner keeps none
(`WIRE_SIZE_SYSTEM.md:88`, "the owners keep no counts of their own", stays
true). A place that comes back reaches its owner as an event of the owner's
own: a notice's at its last cell cut, a request's with its answer.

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
The ruled room lowers it to 32.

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

- requests: 1,415 (1001) + 1,415 (1002) + 2 × 2,536 (2009) +
  969,846 (2010) + 2 × 2,391 (2011) + 65,494 (2013) + 4 × 16,020 (2016) = **1,112,104**
  bytes, against 2,118,234 today;
- notices: 2 × (1,000,024 (2002) + 148,632 (2019)) = 2,297,312 bytes, plus
  2 × (the cap in force of 2008 + that of 2015), which follow the tip;
- each owed reply at its cap, as today.

So the bound falls by 1,006,130 bytes, most of it 2010's second place. The
code that changes: `CommandTable::send_room`, `rooms` and
`CapsInForce::started_bound` (`shekyl-link/src/table.rs`), the two
assertions above, and `shekyl-link`'s sender fuzz target, which asserts
`PLACES_A_COMMAND` per command (`fuzz/fuzz_targets/fuzz_sender.rs:228`).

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

**Over the cap** (Rick, 2026-12-26). A hand-over over the cap in force for
its command (2008 and 2015 follow the tip) returns its place to its owner
marked "not taken", and the session stays open. An answer over its cap
closes the session, as now.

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

### LO-3. The inbox — **ruled, 2026-12-26**

Every message to the session spends or returns a token, so each kind's
depth is counted from its own source (Rick, 2026-12-26):

| Kind | Source | Bound |
| --- | --- | --- |
| A hand-over (notice or request) | the places owners hold | 18 |
| An answer from an owner | the reply places owed, less the session's own answers to 1001 and 1002 | 10 |
| A window — DELETED with the stem carrier | the session's one window token, which the relay held | 0 |
| A lease's end | the session's one read lease | 1 |
| A carried stem given up — DELETED with the stem carrier | one slot: it could cross with its places coming back | 0 |
| **The inbox** | | **29** (31 with the carrier) |

The figure is its own constant, `SESSION_INBOX`, summed from those sources
and asserted at compile time. It is not tied to `SEND_ROOM`. A send that
finds the inbox full is a fault of this node's own count: it does not panic
(no `expect`), and the session closes with a cause of its own,
`InboxOverrun` (28).

**One door** (Rick, 2026-12-26). Every answer an owner makes goes through
the inbox, the relay's port's answers on the session's task included. Only
the session's own 1001 and 1002, and its answers to the peer's 1001 and
1002, call the handler directly. A close is the existing latch, where the
first cause stands; a request dropped unanswered closes its session through
it, as now (`handle.rs:404-427`).

### LO-4. No wait cycle — **ruled, 2026-12-26**

- A handle's send never waits: the inbox has room for every token.
- The session never waits on an owner. Every event it sends an owner is a
  send bounded by the tokens that owner holds on it.
- The task serves its inbox at both waits (`session.rs:410`, `:461`). At the
  first, while an owner holds a delivered message, hand-overs and answers
  are still served.
- **The pool request** (Rick, 2026-12-26). The relay's port answers a 2010
  on the session's task and blocks it on the pool owner
  (`Port::txpool_complement`, `NodePoolDoor::shown_rows`, a `recv()`). It
  becomes a question the pool answers later: the question carries the
  `Asked` and its lease, and the answer goes through the session's inbox.

One residue stays for package 8: the relay's port still takes the relay's
`Held` and `Doors` locks on the session's task through `dispatch`.
**Changed 2026-12-27 (package 8):** both locks are gone; the session's
task posts to the relay task and takes nothing of the relay's (#2113).

### LO-5. The carrier, and a stem's verdict — **ruled, 2026-12-26; the carrier half DELETED with the carrier (`BA-T58`): a stem's verdict stays the session's**

**A stem's verdict is the session's** (Rick, 2026-12-26). The relay never
decides that a stem was not sent. Giving one up is a message to the
session, and the session answers "finished" or "not sent".

- At its tick, the relay spends the session's window token.
- If the writer has reported a window taken, the session cuts one and hands
  it over. If not, the window is refused: the carried message stays where
  it was, the same window is next, and the token comes back with the
  outcome "not taken". A refused dummy still spends its tick, as today.
- When a carried message's last cell is cut, the session answers
  "finished", with the time of that cut. The relay draws the embargo at
  that time, not when it hears the answer
  (`shekyl-relay/src/graph/embargo.rs:400`).
- The case the test holds: a stem whose last window is the grace's last
  window. The relay's due step sends that window and releases the lane in
  one step. Today's shape then reports the stem `Discarded` and sends it to
  a second peer. With the session's verdict it is "finished".
- **Plain stems follow the same rule:** sent when the last cell is cut, not
  sent when the session ends first.
- Every unsent stem still goes through the relay's one zone function.
- A tick that comes while the token is out counts as a refused window. That
  needs the session silent for a whole tick, at least 3.3 s.

`windows_left` and `done` go: the relay hears "finished", "not sent" or
"not taken".

### LO-6. A session that has ended — **ruled, 2026-12-26**

As `LO-2`: a hand-over is taken and dropped, its places and keys end with
the session, and the owner hears it once, by `on_closed`. A stem the session
had not finished is "not sent" (`LO-5`): the end the relay hears carries the
stems it did not send.

### LO-7. The writer's acknowledgement — **ruled, 2026-12-26**

The writer reports each cell or window it took. The report is a token,
`Took`, one kind for each lane, and `cell_taken` and `window_taken` take
it, so neither can be called when nothing was taken, and the room checks
before them go. That closes `LO-F4`.

**Which crate defines it.** `shekyl-link` does, because its `Sender` is what
spends one; `shekyl-link` does not depend on the queue's crate
(`shekyl-capped-stream`). The `Sender` mints one `Took` for each lane when
it is made, the queue being empty, and a cut unit carries the `Took` it
was cut with. The queue's crate depends on `shekyl-link` and holds the unit
until its writer releases it; only then does the `Took` come out, and only
the queue can take it out: opening a unit takes a key the `Sender` mints
once with itself and the session moves into the queue when it builds it.
The report carries the upload limiter's state.

### LO-8. The byte queue stays — **ruled, 2026-12-26**

The byte queue between the session and its writer is already the channel
between them. After the change it has one producer, the session's task;
today handles push into it under the link lock. It has one consumer, the
writer, and each lane holds one cell or one window. It passes `OW-R1`:

- only its own state runs under its lock: no I/O, no `.await`;
- every wake is rung inside the same call that changes that state, so no
  caller has to remember one.

Its close stays a latch either end may set, because the writer must stop
even while the session is busy.

### LO-9. Adversaries — **ruled, 2026-12-26**

- **A peer that fills the table.** The session still closes when a peer asks
  past the table. Unchanged.
- **A peer that stops reading.** No reports reach the session, so it cuts
  nothing more. No places come back, so owners hand it nothing more. The
  inbox stays within its capacity. The reply deadline and the write stall
  end the session, as now.
- **A peer that opens many sessions.** Each session is one task and one
  inbox at capacity 31. A message in an inbox points to a shared body. The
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
  (`shekyl-link/src/cell.rs:553`). Its callers stop re-slicing.

## 5. Delay

Delay is the main risk. Read on the code as it is now, before the build's
first commit, and again after:

- hand-over to first cell cut, and the carrier's tick to the window's cut
  (carrier jitter is shape as well as latency), on an idle node and a busy
  one (initial sync plus relay load), on the dev box and the floor device (a
  Raspberry Pi 4), in a measurement build;
- the per-hop rows of a block announcement, read in the in-memory session
  harness (Rick, 2026-12-24; `COVER_BY_SHAPE.md`, "Block propagation
  time"), before and after.

Rick judges the figures.

## 6. LO-Q1. When a reply's deadline starts — **ruled, 2026-12-26**

The reply deadline starts when the request's last cell is cut. Until then
the request's send deadline holds it. A reply that opens before that closes
the session with a cause of its own, `ReplyBeforeAsked` (29). "Leaving" and
"awaiting" are two states of the request's entry, not an optional deadline.

## 7. Also changing

- **The harness probe** locks the link state at nine sites with no task. It
  becomes the owner of the same core the task drives and calls its handlers
  directly.
- **The documents this makes false**, corrected in the build:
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

Both items this section held are read in the build (§9): the dialer test
rig and the p2p harness hold places like any owner, and `awaiting.rs`'s
count is not 2016's places.

## 9. What the build found (2026-12-26)

Where the code contradicted this document, and what was built instead.

- **A closed queue was cut into.** The session cut cells for a writer that
  had stopped, and reported a stem whose last cell it cut that way as
  finished. A closed queue is now cut nothing: the pump stops, a window
  is refused, and nothing on that session finishes
  (`a_closed_queue_is_cut_nothing_and_nothing_finishes`).
- **The owners' keys (`LO-2`).** The session layer takes its owners as
  `Owners<A>`, where `A` names the two keys (`SyncOwner::Ask`,
  `RelayOwner::Ask`), and holds each owner as a trait object over its key.
  The node names chain sync's key, `SyncKey`, and the relay's refill round,
  `RefillKey`; the network takes chain sync's key as a type parameter, so
  `shekyl-p2p` does not depend on the chain-sync runtime.
- **The header planner asks for a place, as the body planner does** (Rick's
  review, 2026-12-26, item 3). The model may stop waiting for a header
  reply at its own deadline (`shekyl-chain-sync/src/runs/mod.rs:132-138`)
  while the session still holds the 2011 place. `CommandTables` gives each
  session's free 2011 places (`header_places`), and the model plans no
  header request on a session with none. The table is read as the model
  was called; the commands run in order after it returns, and each
  header request the call emits takes one from a `HeaderRoom` that
  starts at that count (`HeaderRoom::commit`). A follow-up is wanted
  where it arises and planned at the end of the call where a place is
  free, so one with no place waits for the call that finds its place back
  (`a_follow_up_with_no_header_place_waits_for_one`,
  `a_claim_on_a_session_with_no_header_place_is_planned_no_request`,
  `a_header_request_planned_in_the_call_takes_a_place`). "No place" cannot
  happen for a 2011 or a 2013, and the model has no path for it: the
  owner's arm for it logs and sends nothing. A payload that does not
  encode is its own case (`Unasked::DoesNotEncode`): nothing was sent, and
  the model forgets the request (`Sync::not_encoded`).
- **`AWAITING_PER_SESSION` is not 2016's places.** It counts blocks waiting
  on a session for their bundle bodies, and a wait ends at `AWAITING_AGE`
  with its 2016 still out. It stays a constant beside the places.
- **A 2015 carries a key** (Rick's review, 2026-12-26, item 4). Chain
  sync hands each 2015 over with a `BundleKey` it mints
  (`NoticePlace::send_bundle`); a 2002 and a 2008 alone take the plain
  `send`. The place comes back with the key, sent or "not taken", and
  "not taken" takes from the session's record only the own bundle that
  place carried; the next claim of a dialed session sends it again
  (`a_bundle_not_taken_leaves_only_that_bundle_unrecorded`). A relayed
  bundle's key names nothing in the record.
- **Every stem has its row from hand-over** (Rick's review, 2026-12-26,
  item 1). A plain or carried stem handed to a session is held from then,
  marked in flight, and watched: an arrival from any peer but the ones it
  was handed to ends the row and marks the transaction shown, and nothing
  expires the watch while the session holds the notice. This node's own
  transaction reads held while its first stem is out. A verdict, "finished"
  or "not sent", acts only on a row still out on that session
  (`a_first_sent_stem_seen_while_out_is_shown_and_its_verdict_arms_nothing`,
  `a_waited_stem_seen_while_out_is_shown_and_neither_verdict_holds_it`,
  `an_own_transaction_reads_held_while_its_stem_is_out`,
  `the_successors_echo_while_out_ends_nothing`).
- **A window's line says what the session cut** (Rick's review,
  2026-12-26, item 2). The window token comes back with
  `WindowOutcome::Cut { at }`, the instant the window was cut into the
  connector's queue, or `NotCut`. The relay writes "a carrier window was
  written" for a cut, with its channel and instant, and "a carrier window
  was refused" for a window not cut; no line says whether a window carried
  a stem or dummies (`a_stalled_writer_writes_no_written_line`).
- **The relay's own 2010 still reads the pool by waiting.** `LO-4` names the
  complement this node answers. The refill this node asks for names the
  pool's shown ids, which the relay actor reads with a blocking call
  (`PoolDoor::shown_ids`), on its own task, not a session's.
  **Changed 2026-12-27 (package 8):** the read comes back to the relay
  task as a message (`PoolDoor::shown_then`), and `shown_ids` is gone
  (#2113).
- **The embargo drawn at the verdict's instant.** The relay's graph draws
  a stem's embargo from the instant it is given (`commit_stem`), and the
  actor gives it the instant the verdict carries. No test holds the
  actor's half: nothing in the rig can delay the actor between a cut and
  its hearing of it, so the two instants are the same in every run.
- **Two chain-sync tests went with what they held.**
  `a_reply_is_matched_to_its_request_by_id_in_any_order` held the `Asks`
  map, which `LO-2` removes; the session's
  `a_reply_comes_back_with_its_key_and_place` holds that a reply comes back
  with its own key in any order. `only_a_closed_session_is_gone_to_sync`
  held the mapping of a `SendRefused` to a closed session; nothing is
  refused now, and the owner holds a session as gone only when the session
  layer has said it closed.
- **A cut before the lease's end is heard.** The lease's end comes through
  the inbox with the instant the owner let go, and the receiver's clocks
  resume from that instant. A request the session cut in between, its own
  1002 included, had its reply deadline drawn on the paused clock, and the
  resumed clock found it passed: the session closed its peer at once, as
  late. The full pass under load found it
  (`a_reply_deadline_still_fires_after_another_deadline_did`). The
  entry holds that cut until the clock resumes, and the reply deadline
  is drawn then, from the cut
  (`a_request_cut_before_the_lease_end_is_heard_is_timed_from_its_cut`).
- **A place given back is kept.** No chain-sync unit test can hold a
  place, as only a session mints one; the session rigs hold it. A sync
  stalls if the owner drops a request's place when its answer comes back
  (`a_fresh_node_syncs_a_corpus_from_two_honest_peers_hashing_headers_only`),
  three blocks announced in turn are each relayed only if the owner keeps
  a 2008's place when its notice is taken
  (`more_blocks_than_a_sessions_places_are_each_relayed_in_a_returned_place`),
  and three bundles filed in turn each reach a peer only if it keeps a
  2015's
  (`more_bundles_than_a_sessions_places_each_reach_a_peer_in_a_returned_place`).
  The owner tells the model a session has room for bodies by its free 2013
  places. Were it to say so of a session whose places are all out, the
  request would find none: the slow drip's test holds that no request was
  planned with no place, and with that edit it fails waiting for the sync.
  A request that finds none is logged as an error and its wait still ends
  (Rick, 2026-12-28): a body request is told to the model as unsent for
  want of a place, which frees its span and blames nobody
  (`a_request_with_no_place_frees_its_span_and_marks_nothing`,
  `a_body_request_with_no_place_is_told_as_unsent_for_no_place`), and a
  header request has its deadline armed, whose expiry closes nobody.
- **A batch drains before the model hears what it raised** (Rick,
  2026-12-28). The model plans each request into a place the tables showed
  when it was called, and the owner runs its commands in order after it
  returns. An event raised while they run, the door's room sampled after
  a span's offer among them, waits until the batch has drained; handed
  straight back to the model, the sample planned the next span into the
  place a request later in the same batch was to take, and that request
  was never sent
  (`a_span_offered_in_a_batch_leaves_the_next_request_its_place`).
  The delivery loop (`Owner::drain` in the sync owner) runs a batch,
  delivers what the batch raised, runs the batch each delivery returns,
  depth first, and publishes the frontier and the stall line once, when
  nothing is left. The one other publisher is the warnings wake: when it
  comes due, the input loop weighs the standing warnings again and
  publishes the view, between loops. No batch runs inside another, and no
  line is published from a model that has heard part of what a batch
  raised. Two
  room asks with nothing raised between them are one sample, taken when
  the loop reaches it
  (`a_room_sample_beside_another_with_nothing_between_is_one_sample`).
