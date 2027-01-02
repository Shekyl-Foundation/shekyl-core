# Wire size system: rulings

**Status: OPEN — rulings `WSZ-0`–`WSZ-8` recorded (Rick, 2026-11-20 and 2026-11-21); `WSZ-1` is provisional; every measured figure is unset. Last ruling recorded: 2027-01-01 (the send pace is removed on every connector, `WSZ-7`; `BA-T58`); before it, 2026-12-26 (the send scheduler's places are typed by command, and a request's place is its entitlement, so `SEND_ROOM` is 32; a reply's deadline runs from its request's last cell; [`SESSION_OWNER_ROUND.md`](SESSION_OWNER_ROUND.md)); before it, 2026-12-24 (a receiver drops padding in a message's last cell, `WSZ-1`; the send scheduler's cell length, pace, bound and deadline, `WSZ-7`); before it, 2026-12-22 (the share is every startable command's cap and no longer a check; K is every startable command, 10 since the stem notice is command 2019; the request table is each command's own capacity, R = 11; the deadlines are read at an N-th of the link's rate, N = K + R; open messages take byte-fair turns; the lease).** The cell codec (slice 1, as of 2026-12-07, #1654) and the receive side (slice 2, as of 2026-12-21) are built in `rust/shekyl-link`. The session reads and sends through them (slice 3, as of 2026-12-23), and every send goes through the send scheduler (slice 4, as of 2026-12-24). Every measured figure is provisional. This is the running record of the round, opened 2026-11-20, that puts one link layer below messages for every connector. The cell layout and the receive-state table that implement these rulings are in [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md), draft 3.

**Identifier family:** `WSZ-`, registered at birth (rule 194) in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2. `WSZ-0`–`WSZ-8` are the rulings below. `CBS-` identifiers are [`COVER_BY_SHAPE.md`](COVER_BY_SHAPE.md)'s.

## The test every decision is checked against (Rick, 2026-11-21)

"p2p must always be trustless, and atomic to our local node; our local node is the only thing we control, and therefore the only thing we can 'trust'."

For this layer: every limit is computed from local facts (our caps, our clock, our budget) and fixed at the moment something is admitted. Nothing afterwards adjusts to how the peer behaves, and no rule ranks peers against each other by behaviour.

## Ruled — RULED 2026-11-20 and 2026-11-21 (Rick)

### WSZ-0. Where the cutting lives — RULED 2026-11-20 (Rick)
One link layer below messages, shared by every connector. A cell has a small header (message id, flags, length). Levin's header shrinks to a message header sent once, at the head of each message. No connector cuts its own way. Tor does what Tor does beneath it.

Rick: "I do not want to do a different method for each connector, and TOR does what tor does, that's fine. Yes, we are building a layer of our stack, and it is a unified layer."

**The RPC channel is not a connector under this ruling** (Rick, 2026-12-21). It joins an operator to their own node. The link layer and shaped cover do not apply to it; it keeps its own record layer ([`RPC_CHANNEL.md`](RPC_CHANNEL.md) §4.4, where cover traffic is out of scope, and `RT-O38`).

### WSZ-1. The largest cell a reader accepts — RULED 2026-11-21 (Rick, provisional)
The cell header's length field is two bytes, so no cell exceeds 65,535 bytes. The limit is structural. Senders choose smaller sizes from the texture run; that choice is policy, not wire.

Provisional: "pending the CPU tests, though I think it will be fine." The test owed is the cost of many small cells (header and record per cell) at the sizes the texture run suggests; it is `BA-T59` (registered 2026-12-25).

**Amended 2026-12-24 (Rick, with slice 4's brief): a last cell may carry padding.** Rick: "Why not also a same size on the last cell?" So that a sender may make every cell it emits one size, the last included, a receiver drops whatever follows a message's `declared` bytes in the cell that carries `LAST`. It is not appended, not charged and not read, and the message is delivered at exactly `declared` ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §5, transition 12). A cell without `LAST` carries no padding: one byte past what its message still owes closes, so a message's end is always marked. A last cell with fewer bytes than the message owes still closes. The limit above stands: a receiver accepts any cell size up to the header's limit, and one size for every cell is the sender's policy, not a wire rule. A peer gains at most one cell of ignored bytes a message. This is not the padding ruled out on 2026-11-19, which was every transaction padded up to one fixed unit of tens of kilobytes; the cost here is under one cell a message. Every node must hold this rule before any sender pads, so it ships in the alpha.14 cut with the new wire.

### WSZ-2. What entitles a reply — RULED 2026-11-21 (Rick)
A request id on the wire. The requester puts an id on each request; the reply's opening cell names it. The session keeps a table: id, expected reply command, largest size, deadline.

- An id is a counter per session and direction.
- The entitlement is consumed at the reply's opening cell. A second reply to the same id is refused.
- An unknown id closes the session.
- The handshake and timed sync use the same mechanism.
- No cancel message for now.

**Amended 2026-12-06 (the §6 walk, items 2, 6 and 7):** the request id is 4 bytes. A reply that misses its deadline closes the session, whether it had started or not, so there is no expired-id list. That supersedes the lean this ruling first left open (remember expired ids and drop late replies).

### WSZ-3. What the budget charges, and when — RULED 2026-11-21 (Rick)
The declared length, at admission.

- The opening cell declares the message's length. That length is charged before any buffer exists.
- For a reply, the charge is made when the request is sent.
- Memory is allocated only as bytes arrive.
- The charge is released when the owner drops the message; it travels with the message as the `Taken` permit does.
- A message that runs past its declared length is cut off and the session closed. A declared length over the command's cap is refused before any charge.

Consequences: an admitted message never needs more budget to finish; this node never stops reading a session to protect memory; a reply is never refused for lack of room.

### WSZ-4. When the budget is full — RULED 2026-11-21 (Rick)
Two pools, a per-session share, and refusal.

- One pool is only for replies to this node's own requests. No peer can draw on it.
- The other is for messages peers start. Each session holds at most a fixed share of it.
- When the second pool is full, a new opening is refused: its cells are read and dropped, the session stays open, and this node fetches what it missed by request.
- **Amended 2026-11-21:** eviction of the slowest message is struck, not held in reserve. It ranks peers by behaviour and fails the test above. Refusal and fetching by request are the only responses to a full pool.

Sizes: "we will determine the optimal size once it is built and we run it across different platforms." The pool sizes and the session share are measured figures, not set in design.

**Amended 2026-11-28 (Rick): "drop the shared pool."** A shared pool that refuses peers while this node's own sends continue marks those sends ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §6, item 8), the fault the mempool owner removed from its lanes (#1581, `POOL_OWNER_ROUND.md` A1). So there is no shared pool for messages peers start: each session's share is its own bound, a new opening is refused only when its own session's share is full, and no figure shared across sessions refuses anyone. This node's own traffic has no priority over a peer's. The node-wide byte total is the share times the session ceiling: a consequence, not a separate figure. The bullets above read with this amendment: "the second pool is full" is a session's own share.

**Amended 2026-12-06 (the §6 walk, item 3): "yes, the share becomes a protocol figure."** The share is the same on every node: the largest message a peer may start, plus room for its one-cell messages. A peer past its share is closed, as K+1 closes it; "refused" above becomes "closed" for messages a peer starts, and no refusal is signalled, because none is left to signal. The node-wide bound stays local: the share times this node's own session ceiling. The share is set once every cap a peer may start under has a Shekyl derivation (the cap census below).

**Amended 2026-12-21 (Rick, with slice 2's brief).** The share is the sum of the caps in force of the multi-cell commands a peer may start, plus room for one held one-cell message. It replaces "the largest message a peer may start": K lets each of those commands have one message open at once, so an honest peer may have all of them open at their caps, and the smaller share would close it. It is computed by rule from the caps in force, the advertised tip's floor included, so it is the same on every node at the same advertised tip and is not a measured figure. It counts no message an owner still holds, because the session does not read while one is held; a test holds that ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §5, "Clocks", and §6, item 3). When the caps in force move, the share moves with them; a share that shrinks under what is already charged closes nothing and bounds the next admission. The room beside the multi-cell caps holds one one-cell message sent whole: two one-cell messages cut into smaller cells, held open beside every multi-cell command at its cap, pass the share and close the session (`WSZ-7`, amended 2026-12-21). Rejected: the largest message plus that room, with a sender that queues past the share; that puts transactions back behind blocks. Built in slice 2 as `Share` (`rust/shekyl-link/src/budget.rs`), whose only constructor takes the caps in force.

**Amended 2026-12-22 (Rick, with slice 3's brief): reverses the 2026-12-21 amendment's sum.** Once the handshake is done the share is the sum of the caps in force of every command a peer may start; before it, the handshake's cap. The one-cell room above did not hold: a one-cell command cut smaller (`WSZ-1`) is open like any other, so two of them beside every multi-cell command at its cap passed it, and an honest peer could be closed. The share is no longer a check. One unfinished message a command, each within its cap, and the lease (`WSZ-6`, amended 2026-12-22) already keep what a peer has charged within the sum, so no admission could fail it; transition 7 is retired and its number is not reused ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §5). The share stays as the session's derived memory figure, which this node's session ceiling multiplies. It is still computed by rule from the caps in force, and a share that shrinks under what is charged still closes nothing. At a tip with no archival section it is 6,234,216 bytes, the stem notice's cap counted (`WSZ-6`, amended 2026-12-22, the stem notice).

### WSZ-5. The clock for an unfinished message — RULED 2026-11-21 (Rick)
One deadline per message, fixed at admission.

- It is computed from the declared length at a floor rate, plus an allowance. Bytes arriving do not extend it.
- A second fixed deadline, also set at admission, requires something to follow the opening cell. It is a deadline, not a measure of pace.
- Neither clock runs while this node is the one not reading (the rule the session's invoke deadline had at `ca7085028a`; the session pauses the receiver's clocks for a lease, `owners.rs`).
- A reply uses its request's deadline. What happens to the session stays with the owner. **Amended 2026-12-06 (the §6 walk, items 6 and 7):** the session closes. **Amended 2026-12-26 (Rick, `LO-Q1`):** the reply's deadline starts when its request's last cell is cut; until then the request's send deadline holds it, and a reply that opens before that closes the session under its own kind (`ReplyBeforeAsked`, close kind 29).
- An expired peer-started message closes the session.

Rejected: a per-interval progress rule. It makes this node's state depend on another node's pace (the test above); it misjudges honest slow peers; an attacker sidesteps it by dripping at the floor rate; and it lets an on-path adversary close honest sessions by delaying one interval.

Figures (floor rate, allowance, second-cell deadline) come from the texture run and the platform tests. Since 2026-12-06 a missed reply deadline closes the session, so the floor rate and allowance must let an honest Tor peer pass: that is an acceptance test for them.

**Amended 2026-12-21 (Rick, with slice 2's brief).** The figures are provisional until the platform tests set them (`BA-T52`), and each has a row in the measurement ledger and a line in the release checklist. The floor rate is `SYNC_RATE_FLOOR`, 8 KiB/s; the allowance is 30 s; the second-cell deadline is 120 s, which is asserted to be at least the allowance plus one largest cell at the floor rate. `CBS-E1`'s floor rate, what an idle link carries, is not this figure. The rate is per message, and open messages take turns (`WSZ-7`), so `BA-T52` measures it with every command K counts open at once, and an honest Tor peer passing that run is the acceptance test. "This node is the one not reading" is an owner holding a delivered message (`WSZ-6`, amended 2026-12-21); the receiver's clock takes that pause as an input.

**Amended 2026-12-22 (Rick, with slice 3's brief).** A link carries at most N messages at once in one direction: the K commands a peer may start (`WSZ-6`) and the R requests this node may have awaiting replies. Open messages take byte-fair turns (`WSZ-7`), so each gets an N-th of the link's rate, and both deadlines are read at that share:
- the total deadline is `declared` × N ÷ `LINK_FLOOR_RATE`, plus the allowance;
- the second-cell deadline is N × `MAX_CELL_LEN` ÷ `LINK_FLOOR_RATE`, plus the allowance.

Only the rate (`LINK_FLOOR_RATE`, the link's and not one message's) and the allowance are measured. The allowance is `BA-T52`'s, with N messages open over the managed Tor. The rate is set from one reading of the "after" run (`BA-T58`; Rick, 2026-12-25): sustained per-session throughput on onion sessions, from the cell walker's record. It is confirmed at 8 KiB/s on that reading (Rick, 2027-01-02): the lowest run read 14,191 B/s, on healthy links between two hosts, and `BA-T52` still tests slow links. An honest Tor peer passing is the acceptance test. The second-cell deadline is derived, not measured. R is a protocol figure (`REQUEST_TABLE_CAPACITY`), the same on every node as K and the share are (Rick, 2026-12-24, amending 2026-12-22): the sum of one capacity for each request command, what an honest node's plans need of one session at once. Both ends compute their deadlines from N = K + R, and each end holds its peer to the capacities: a request that arrives while this node already owes as many replies of its answering command as the table allows closes the session, under its own kind (`RequestPastTable`, close kind 27). A request takes its reply's place when it is delivered to its owner and holds it until the reply has left the scheduler, so a reply this node owes is never refused for room. A reply has left when its last cell is cut for the transport, which is before the peer can hold it whole and free its own entry, so a peer that keeps to the table never reaches the close. They are 1002: 1; 2010: 1; 2011: 2 (the extending request and the follow-up); 2013: 1 (one span a session, reopened by a floor-device measurement of a one-peer sync idle between spans); 2016: 4; 2009: 2 (one round for an honest announce, and a one-block reorg). R is 11, asserted at compile time as the sum, and with K = 10 (`WSZ-6`) N is 21. Each figure is provisional and has a ledger row. The session sends every request through the table (`WSZ-8` step 3), and the owners keep no counts of their own: the places they hold are the count (amended 2026-12-26, `LO-1`). The rate is no longer held equal to chain sync's `SYNC_RATE_FLOOR`; it starts at the same 8 KiB/s.

### WSZ-6. How many messages a session may have open — RULED 2026-11-21 (Rick)
A protocol constant K, per connection and direction, the same for every node. "It's the first, per connection."

- At most K peer-started messages may be unfinished at once on one connection in one direction.
- Replies are not counted. They are bounded by this node's own request table; a reply's message id is its request id, and a flag in the cell header says which kind the id is.
- A message that fits in one cell never counts.
- Opening one more than K closes the session. Reusing an id while its message is unfinished closes the session.
- A sender with more than K ready queues the rest itself.

Rejected: a node-wide total divided by the connection count. A peer cannot know it, and probing it would reveal the connection count. The node-wide bound is in bytes (WSZ-4).

K's value comes from the texture run. **Amended 2026-12-05 (`WSZ-8`):** K is derived from the protocol.

**Amended 2026-12-07 (Rick, [`CAP_DERIVATION_BRIEF.md`](CAP_DERIVATION_BRIEF.md)):** K is one unfinished peer-started message per command, per session, per direction. A second message of a command whose last is still unfinished closes the session; a sender queues it until the first is done. K's value follows: the number of peer-started commands whose cap exceeds what one cell carries, computed at compile time from the command table. It is 4: the transaction notice (2002), the compact block notice (2008), the pool refill request (2010) and the bundle notice (2015). A derivation that brings a cap within one cell drops that command out of K. A command whose cap is set at run time counts in K whatever its value: 2008 and 2015 take the tip's section caps (`SO-D12u`, [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §18.5), so K stays 4 and does not move with chain state. The bullets above read with this amendment: "opening one more than K" is opening a second of one command.

**Amended 2026-12-21 (Rick, with slice 2's brief).** K is 4 since #1966 brought the headers request within one cell: 2002, 2008, 2010 and 2015. It is computed from the command table (`LINK_COMMANDS`, `shekyl-levin`) and asserted at compile time. Before the handshake only the handshake command is admitted, at its one-cell cap. One per command holds for every command: a one-cell command's message cut into smaller cells (`WSZ-1`) is open until its last cell, and a second of that command meanwhile closes the session. A message an owner still holds is not counted: the session does not read while an owner holds a delivered message, so none is held beside an open set. That is a tested invariant in `shekyl-p2p-session`, and the session wiring keeps it green (`WSZ-8` step 3). Rejected: keep reading and count a held message toward K, which closes an honest peer that sends its next transaction notice while this node processes the last. Rejected: per-command permits, which double the share to cover a held and an open message of every command, for parallelism nothing needs yet.

**Amended 2026-12-22 (Rick, with slice 3's brief): reverses the 2026-12-21 amendment's K.** K is every command a peer may start once the handshake is done, whatever its cap: 1002, 2002, 2008, 2009, 2010, 2011, 2013, 2015 and 2016, so 9. A one-cell command counts, because a sender may cut its message smaller (`WSZ-1`) and it is then open like any other; the multi-cell classification is deleted. K is counted from `LINK_COMMANDS` and asserted at compile time. Once the handshake is done, a peer that starts it again closes at its opening cell, under its own cause.
- **The lease.** The owner's `Taken` owns the delivered message's `Charge`: holding the bytes is holding the session's one permit, and dropping either drops both. The session's queue depth stays 1. An owner keeps a lease only while it waits on local work, and otherwise moves the bytes under its own bound and drops it. The hold time is reported per command; it is what a slot per command would be reconsidered on. Built with the session on cells (`WSZ-8` step 3).
- **Replies.** The request table holds at most R requests awaiting replies, those whose replies have opened included. Each request command has its own capacity and R is their sum (`WSZ-5`, amended 2026-12-22), so a command at its capacity takes no place from another. **Amended 2026-12-26 (Rick, `LO-1`):** a request command's capacity is the places the session gives its owner. A request is sent only in one, and the place comes back with the answer, so no request is past R and none is refused.

**Amended 2026-12-22 (Rick, after slice 3's survey): the stem notice.** A stem notice is its own command, 2019, and 2002 is the fluff notice only. K is 10: 1002, 2002, 2008, 2009, 2010, 2011, 2013, 2015, 2016 and 2019. One unfinished message a command would otherwise close a session on which the relay's carrier has a stem open across windows when a fluff to the same peer goes out. The stem notice's cap is what one may carry, a transaction at the weight limit in the notice's own encoding (`CAP_STEM_TRANSACTION`), and the carrier's longest run in windows follows from that cap and the window and is asserted at compile time. The `dandelionpp_fluff` member of 2002 is deleted, and an arrival's kind is its command. Rejected: a "carrier command"; holding other 2002s until a stem finishes.

**REJECTED 2026-12-22 (Rick): one slot a command.** Reviewed: a slot for each command, with the lease as the slot and a reader that stalls only when a held command opens again. It would ease head-of-line blocking: serving a body request stops the session reading that peer's transaction notices and replies. Rejected because it solves a problem nobody has measured:
- No measurement shows the head-of-line wait harms anything. A node has many peers, and the clocks pause while a message is held, so nobody is closed.
- It does not remove whole-stream stalls: a second 2002 behind a held batch still stalls the stream.
- It costs a stall outcome, an owner survey, five concurrent serves a peer, and slot bookkeeping for replies.

The one lease already gives the structural part (holding the bytes is holding the permit) at a fraction of the cost. **Reopen when** a floor-device measurement shows a session's reader held by serving for long enough to delay that peer's relayed transactions or this node's replies by more than the deadline allowance (`DEADLINE_ALLOWANCE`). The measurement exists: the session layer reports how long each delivered message was held, by command, and the network keeps the count, the sum and the longest (`Network::hold_times`, `rust/shekyl-p2p/src/facts.rs`) and logs them at stop.

### WSZ-7. The send-side schedule — RULED 2026-11-21 (Rick)
One schedule that cannot see content.

- The link's send rate depends only on how long its own queue has been non-empty. An idle link starts at the ordinary pace, speeds up while there is more to send, and settles back when the queue empties.
- The first cell always leaves at once (`CBS-R4`).
- Open messages take turns, one cell each.
- The receiver enforces no pace.
- One scheduler per session, in the link layer, between the session's messages and the connector's encode step. The operator's upload limiter stays where it is and sees cells.
- **Floor on cell size:** a cell that is not the last of its message carries at least F bytes; a smaller one closes the session. F comes from the CPU test.
- **Send queue:** `SEND_QUEUE_BYTES` (100 MB) is replaced by a derived bound: K open messages plus a small count of waiting ones.

Rejected: two classes (paced transactions, unpaced bulk), which the Round 0 proposed. A paced flow would mark itself as a transaction; a class is a category of difference. Rejected: one fixed rate, which slows chain sync.

**Amended 2026-12-21 (Rick, with slice 2's brief).** A sender with every command K counts open does not hold one back to stay under the share: the share holds all of them at their caps (`WSZ-4`, amended 2026-12-21), and a notice held behind a block is the timing correlation K exists to remove. The share's room for one-cell messages is one message sent whole, so the sender this layer ships sends a message that fits one cell in one cell, and cuts smaller (`WSZ-1`) only messages longer than one. The send queue's bound is K = 4 open messages plus the waiting count.

**Amended 2026-12-22 (Rick, with slice 3's brief).** Turns are byte-fair: each open message gets an equal share of the link's bytes, whatever the size of its cells, so a message cut into small cells takes no less than one in full cells and no more. That is what lets `WSZ-5` read each message's deadlines at an N-th of the link's rate. A sender may cut any message, one-cell ones included (`WSZ-1`); the share holds them all (`WSZ-4`, amended 2026-12-22), and the 2026-12-21 amendment's rule that a one-cell message goes in one cell, with its bound of K = 4 open messages, is withdrawn. The send queue's bound is N open messages plus the waiting count.

**Amended 2026-12-24 (Rick, with slice 4's brief and its amendment 1): the scheduler's figures and its rules, as built in `rust/shekyl-link` (`Sender`).**

- **One cell length (S1).** Rick: "Why not also a same size on the last cell?" Every cell this node sends is exactly `SEND_CELL_LEN` long, header included, and a message's last cell is padded up to it (`WSZ-1`, amended 2026-12-24). One cell each is then byte-fair with no counters, a watcher sees one piece size for blocks, sync and transactions alike, and a message's length shows only to the nearest cell. The cost is under one cell a message. Provisional figure: 1,024 bytes, twice the receiver's floor (`NON_FINAL_BODY_FLOOR`); the CPU and platform tests confirm or move it (`WSZ-8` step 5). It is this sender's policy, not a wire rule. Rejected: sizes drawn from the texture run's burst distribution, which was read on the old wire and changes the moment this ships.
- **One state variable (S2). Withdrawn 2027-01-01 with the pace (below).** Rick: "Agree, testing will tell us some about this approach." A session and direction has the age of its backlog: it rises with the clock while the scheduler holds an unsent paced cell, falls at the same speed while it holds none, and stays within `[0, A_MAX]`. The rate is `START_RATE` × 2^(age ÷ `DOUBLING`), on wire bytes, and nothing else enters it: not the command, not the count of open messages, not their sizes. Provisional figures: `START_RATE` 16 KiB a second, `DOUBLING` 1 s. `A_MAX` is derived: the age at which the rate passes what any link carries (10 Gbit/s), 17 s at these figures. An idle scheduler holds one cell's credit, so the first cell leaves at once. Constant assertions hold `START_RATE >= LINK_FLOOR_RATE`, and the same in the bytes a receiver's deadlines count: the starting rate less each cell's header is still the floor.
- **No jitter (S3).** Rick: "I'd like to avoid jitter by having a natural cadence that does the job, so agree, add jitter only if necessary AND it actually provides value." The pace is deterministic. Reopening needs both: `CBS-E5`'s test still separates sends from other traffic on spacing, and a measured trial shows jitter removes that separation. Until both, there is no jitter and no code symbol for it.
- **The carrier's window (S4).** Rick: "For now, I'm likely to say keep it but mark it as something we need to revisit if it is no longer providing value." The stem carrier keeps its timing and its length. A window is one indivisible emission of `WINDOW_CELLS` (20) cells of `SEND_CELL_LEN`: the next cells of a stem notice, its last padded, and dummy cells for the rest. It leaves at the carrier's tick, ahead of paced cells and outside the turns, and it does not count toward the backlog's age: the two pacers are independent. The carrier's window length is checked against the scheduler's at compile time. The revisit is [`COVER_BY_SHAPE.md`](COVER_BY_SHAPE.md)'s, beside `CBS-E5`.
- **The bound (T.1; amended 2026-12-26, Rick, `LO-1`).** The scheduler holds at most `PLACES_A_NOTICE` (2) messages of each notice this node starts, one open and one waiting for it to leave; each request command's in-flight figure, since a request's place is its entitlement and returns with the answer; and one reply for each request a peer may have awaiting it: `SEND_ROOM`, 32, counted from the command table. A place is typed by its command and carries its session; the session mints them all and hands each owner the places for its commands, and a hand-over spends one. So the count is kept in one place, and no send is refused for room: an owner with no place holds the message back or drops it. The session's own timed sync always has a place, by constant assertion, and a reply this node owes has the place its request took at delivery (`WSZ-5`) (`LINK_LAYER_LAYOUT.md` §8, "Places" and "Held by type"). `SEND_QUEUE_BYTES`, the `QueueFull` refusal and the `SendQueueFull` close are deleted; close kind 13 is retired and its number is not reused.
- **The connector's queue (T.4).** It holds one cell and one carrier window on every session, covered or not (`CONNECTOR_QUEUE`), so no session differs.
- **The send deadline (T.2).** Every message the scheduler takes has `WSZ-5`'s total deadline, declared × N ÷ `LINK_FLOOR_RATE` + `DEADLINE_ALLOWANCE`: the figure a receiver would hold it to, not a second timeout. A message that has not fully left by then closes the session as `SendStalled` (close kind 26). It runs from the instant the message can first send: hand-over, or for a message waiting behind another of its command, the instant that one has left (Rick, 2026-12-24). It mirrors the receiver, whose clock starts at the opening cell, which the peer would refuse until then. A message has left when this node's transport has taken its last cell, not when the peer has read it, so a peer can stall a sender by at most what the socket and the connector's queue hold. The clock stops while this node's own upload limiter holds the bytes, and for nothing else. A carrier window is a piece of its stem notice and the notice's deadline covers it; a dummy window is not a message and has none. Only a peer that reads below the floor is closed by it, and it does not read replies, so a timed-sync answer sent blind does not defeat it.

- **The bound, in bytes (Rick, 2026-12-24).** Every message is held to its cap when it is handed over: a command with a fixed cap at that cap, a command whose cap follows the tip at the cap in force on the session, and a reply at what its command's cap is, or for a body reply (2014, 2017) at what the serving rule allows it, the bodies within `BODIES_RESPONSE_BYTES` or one body when the first is larger. A notice over its cap comes back to its owner "not taken" and the session stays open; a reply over its cap closes the session (amended 2026-12-26, `LO-2`). So the bytes a session's scheduler holds are a function of the caps in force, as the receive share is: each notice this node starts twice and each request times its in-flight figure, each at its cap (`CapsInForce::started_bound`; 11,465,132 bytes at a tip whose sections are empty), and each owed reply at its cap. `Sender::held_bytes` is within `Sender::bound_bytes`, the caps of what it took, and that within the bound; the scheduler's fuzz target and a session test assert both.

**Amended 2027-01-01 (Rick, `BA-T58`): the send pace is removed on every connector.** `BA-T58` read the pace on Tor and on clearnet (`docs/benchmarks/ba_t58_cover_reading_20261228.md`, #2128). On Tor it hid no own send. On clearnet its one gain was on a transaction sharing a burst with other traffic, at the highest load step. It cost about 63 ms a hop for a two-cell block announcement, about 485 ms for a full one, and 0.7 to 3.9 s on the replies the measuring nodes sent. So `START_RATE`, `DOUBLING`, `A_MAX`, the backlog's age, the cell interval and the sender's due time are deleted, and a cell leaves when the socket takes it: while the transport can take a cell nothing waits. The one cell length (S1), no jitter (S3) and the turns stay, and no faster pace is run. `fixed_cost` and `meets_deadlines`, which read `START_RATE`, are derived from `LINK_FLOOR_RATE`, which stays 8 KiB/s: one cell with 21 messages open costs 2.625 s of the 30 s allowance, and 240 open messages meet it. The carrier's window (S4) is not ruled on by this amendment.

Open for the observer test: the lone message on an idle link (`CBS-E3`, filler).

### WSZ-8. Order of work — RULED 2026-11-21 (Rick)
Design now, build beside the texture run, figures provisional. "yes, a and this order is fine."

1. #1489 lands as the interim bound.
2. The design goes into the repo as a draft PR: the rulings, the cell layout and the receive-state table. A second agent attacks it.
3. The build follows in slices, none needing a measured figure: the cell codec (slice 1, built in `rust/shekyl-link`, as of 2026-12-07, #1654); the receive side (admission, the share, deadlines; slice 2, built there as of 2026-12-21); request ids through the session and chain sync; the send scheduler (slice 4, built there as of 2026-12-24); the deletions (slice 5, done as of 2026-12-25: the frame codec before cells is deleted from `shekyl-levin`, reader, fragment code, bucket header and message builders, with the conformance harness that compared it and the session's check for its signature; no packet limit was left to delete). Each figure is a named constant marked provisional, with the measurement that settles it and a release-checklist line.
4. The texture run proceeds on alpha.12 unchanged: the "before" reading. It sets the piece size, the speed-up curve, K and the floor rate.
5. The CPU and platform tests run on the built layer. They set F and the deadline allowance (`BA-T52`), and clear WSZ-1's provisional mark. The share is computed by rule (`WSZ-4`, amended 2026-12-21).
6. The texture run is repeated on the new wire: the "after" reading against the pass mark (`CBS-E5`), which also decides filler (`CBS-E3`). One reading of this run sets `LINK_FLOOR_RATE` (`WSZ-5`; `BA-T58`). **Run 2026-12-30 to 2027-01-01; ruled 2027-01-01 (`BA-T58`):** the pace is removed (`WSZ-7`, amended 2027-01-01). **Ruled 2027-01-02:** `LINK_FLOOR_RATE` is confirmed at 8 KiB/s; no filler is added (`CBS-E3`, closed with the pace); the stem carrier is kept, and tested on nodes with Tor off (`CBS-E5`).
7. The Noise flip is done: it went in alpha.13 on the interim framer, without waiting on this work (Rick, 2026-11-23), and the encrypted transport is the only clearnet transport. What remains of this step is the fleet rehearsal, on the final wire, after step 6 and before the alpha.14 cut.

**Amended 2026-12-05 (Rick): "yes."** K is derived from the protocol, not from the texture run. The `CBS-E1` captures see encrypted bytes per connection, never messages, so no capture can count messages in flight; step 4 listing K among the texture run's figures was the design agent's error. K is the most peer-started messages longer than one cell that one session legitimately has unfinished at once in one direction, from the protocol's own concurrency: the messages a peer sends unasked, the relay's among them. What `WSZ-6` does not count does not set it: chain sync's requests are one cell each, and their replies are bounded by this node's own request table. The "after" run (step 6) checks it. `CBS-E1`'s tables ([`cbs_e1_link_texture_20261120.md`](../benchmarks/cbs_e1_link_texture_20261120.md), results 2026-12-05) give the piece size and the floor rate, and the speed-up curve up to 185 transactions an hour, a quarter of the design load; the rest of the curve comes from the "after" run with the load generator fixed. Steps 4 and 6 read with this amendment.

Effect on cover by shape: `CBS-E6` and `CBS-E7` are answered by cells, interleaving and K. `CBS-E2` stands (a relay validates a whole transaction before forwarding). `CBS-E3` and `CBS-E5` wait for step 6.

## The layout's §6 walk — RULED 2026-12-06 (Rick)

The eight points [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §6 left open, walked on 2026-12-06 and read at dev `598700aa59`.

### Item 2. Request id width — RULED 2026-12-06 (Rick: "yes to 4-byte ids")
- The request id is 4 bytes, as the layout's §2 already lays out. Ids never wrap in practice, so no rule has to tell an old id from a new one.
- Rejected: 2 bytes. It saves under 1 % of a link's bytes, does not change the shape a watcher sees (the header is inside the encryption), and makes a late reply able to aim at a newer request with the same id.

### Item 3. One-cell messages and a full share — RULED 2026-12-06 (Rick: "yes, the share becomes a protocol figure")
- **The share is a protocol figure,** the same on every node, like K: the largest message a peer may start, plus room for its one-cell messages (amended 2026-12-21, `WSZ-4`: the sum of the multi-cell caps, plus one one-cell message). The node-wide bound stays local: the share times this node's own session ceiling.
- **A peer that exceeds its share is closed,** as a second unfinished message of one command closes it (the layout's transition 6). An honest peer never reaches it, so no honest request is left without an answer.
- **Amends `WSZ-4`** ("refused" becomes "closed" for messages a peer starts). Item 1 (a refusal signal) falls away; item 5 reduces to replies, which K does not count.
- Accepted: a node that is behind may hold a smaller chain-dependent cap than its peer and close an honest sender. The layout's transition 5 already has that exposure.
- **Rick, with the ruling:** the caps were "inherited from Monero with no basis in Shekyl at all". The share cannot be set until every cap a peer may start under is derived from Shekyl's own figures (the census below).

### The cap census and who derives — RULED 2026-12-06 (Rick: "Agree with all")
Read at dev `598700aa59`. Eight caps a message may be sent under had no Shekyl basis; the header request and the body request, found later, are the ninth and tenth:

| What | Today | Origin | Derived by |
| --- | --- | --- | --- |
| Transaction size, CEN-H1 (consensus) | 1,000,000 B | Monero `CRYPTONOTE_MAX_TX_SIZE` (`rust/shekyl-chain-rules/src/rules/tx.rs:200`, `rust/shekyl-wire/src/transaction.rs:198`) | the CEN-I4 lane, from the largest legal shape |
| Transaction notice | 1,000,044 B | follows the line above | follows |
| Bundle notice | set at run time | derived: one bundle at the bundle bound over the tip window's sizes (`new_bundle_cap`, `rust/shekyl-levin/src/payload/section_caps.rs`; `SO-D12u`) | the archival lane |
| Bundle bodies reply | set per request | derived: the encoding of the bodies the request's references fix (`ResponseBundleBodiesSize`, `section_caps.rs`; `SO-D12u`) | the archival lane |
| Compact block notice | set at run time | derived: the largest block and transactions plus the references term of the section bound over the tip window's sizes (`new_compact_block_cap`, `section_caps.rs`; `SO-D12u`) | the cover lane |
| Missing-transactions request | 2,536 B | derived: a request naming `MAX_BLOCK_TXS` indices, ⌊`block_weight_max_bytes` ÷ `MIN_TX_WEIGHT`⌋ = 303 (`missing_tx_request_len`, `rust/shekyl-levin/src/payload/notifies.rs`); one cell | the cover lane |
| Pool refill request | 969,846 B | derived: a request naming `MAX_POOL_TXS` hashes, CEN-M10's limit at the maximum block weight ÷ `MIN_TX_WEIGHT`: ⌊100 × 4,000,000 ÷ 13,198⌋ = 30,307 (`CAP_GET_TXPOOL_COMPLEMENT`, `rust/shekyl-levin/src/payload/notifies.rs`) | the cover lane |
| Header request | 2,391 B | derived: a request naming `MAX_LOCATOR_IDS` blocks, the sparse locator's length at the highest tip a height can hold: 10 newest, 63 doubling steps, genesis = 74 (`rust/shekyl-levin/src/payload/sync.rs`); one cell | the cover lane |
| Body request | 65,494 B | derived: a request naming as many hashes as one cell holds, `MAX_BODIES_REQUESTED` = 2,046 (`rust/shekyl-levin/src/payload/sync.rs`; Rick, 2026-12-21); one cell. It is what a peer may ask, not what a node asks: a span names at most the free seats of the node's own arrival window, reported at run time | the cover lane |
| Block bodies reply | set per request | derived: the larger of `BODIES_RESPONSE_BYTES`, which counts bodies as encoded (`encoded_body_len`), and one largest encoded body at the section bound over the span's sizes, plus the root and the two hash lists (`response_bodies_cap`, `section_caps.rs`; `SO-D12u`) | the cover lane |

- Every cap gets a const assertion tying it to its derivation, as the derived caps already have.
- The codec refuses a pool refill request naming more than `MAX_POOL_TXS` hashes on both sides. It refuses a missing-transactions request naming more than `MAX_BLOCK_TXS` indices on both sides, and chain sync closes a session whose announced body lists more transactions than that, rather than send a request the server must refuse.
- The pool refill reply (2018) is derived from its own encoding with one `MAX_TX_SIZE` transaction, 1,000,027 B, and the answering node fills its batch by exact encoded size (`ResponseTxpoolComplementSize`), so every legal transaction is carried.
- The block caps are written as functions of the block-size rule, not as numbers.
- The packet limits are deleted (`PWD-T6`, 2026-12-07). The four commands that carry a bundle section take caps set from chain state (`SO-D12u`, [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §18.5): 2008 and 2015 the caps the node advertises with its tip, 2014 and 2017 the cap the request registers before it is sent. An answer nobody asked for takes the handshake's cap.
- The cell codec does not wait. The receive side and the share wait for the census.

### Item 4. What the charge counts — RULED 2026-12-06 (Rick)
- **The charge counts wire bytes:** the message's declared length. Rick: "because that is much more universal, and also usually a more common limiting factor." The code runs on everything from a Raspberry Pi 4 to a gaming machine to a cloud server; compute is not the limit, and memory and compute are what an operator can change ("I can easily upgrade my cloud server or actual machine with more memory, but I really can't increase my internet speed").
- Decoding's extra memory is a derived upper-bound multiple per command, with a test that decodes each command's largest legal message and fails past it. The multiple sets the node-wide memory figure (share × multiple × this node's session ceiling), never the share.

### Item 5. Discarding and K — closed by item 3 (2026-12-06)
- Discarding then held only replies (draft 1 of the layout, transitions 10 and 17), which K does not count; replies are bounded by this node's own request table (`WSZ-2`). Nothing was left to rule, and items 6 and 7 then deleted Discarding.

### Items 6 and 7. A reply that misses its deadline — RULED 2026-12-06 (Rick: "agree, close it")
- **A missed reply deadline closes the session,** whether the reply had started (draft 1 of the layout, transition 17) or had not (transition 10), as a missed deadline on a message the peer started already does (transition 15). One rule for every deadline.
- **Deleted:** the Discarding state, the expired-id list and its two bounds (item 7). A message is Absent or Open.
- Reason: the deadline is set at the reply's size at the floor rate plus an allowance; a peer that misses it is below the network's floor, and reading the rest of its reply spends bandwidth, the scarce resource (item 4), on bytes that are thrown away.
- **Amends `WSZ-5`:** "what happens to the session stays with the owner" becomes "the session closes". Supersedes `WSZ-2`'s unsettled lean (remember expired ids and drop late replies).
- **Condition:** `WSZ-5`'s floor rate and allowance are set so an honest Tor peer passes; that is an acceptance test for those figures.

### Item 8
Settled by `WSZ-4`'s amendment of 2026-11-28.

### The walk — closed 2026-12-06
Items 2, 3, 4, 6 and 7 ruled; item 1 fell away with item 3; item 5 closed by item 3; item 8 settled by the `WSZ-4` amendment of 2026-11-28. The build follows in slices; the first is [`LINK_LAYER_SLICE_1_BRIEF.md`](LINK_LAYER_SLICE_1_BRIEF.md).

## Open

The deadline allowance (`BA-T52`) and F, which the platform tests set (`WSZ-8` step 5). `LINK_FLOOR_RATE` is confirmed at 8 KiB/s on the "after" run (`WSZ-8` step 6; Rick, 2027-01-02). Request ids through the session and chain sync are built (`WSZ-8` step 3, as of 2026-12-23), and so is the send scheduler (`WSZ-7`, amended 2026-12-24). `SEND_CELL_LEN` is provisional until the CPU and platform tests (`WSZ-8` step 5); `START_RATE` and `DOUBLING` are deleted with the pace (`WSZ-7`, amended 2027-01-01). The deletions are done (`WSZ-8` step 3, as of 2026-12-25). Next are the measurements (`WSZ-8` steps 5 and 6).
