# Wire size system: rulings

**Status: OPEN — rulings `WSZ-0`–`WSZ-8` recorded (Rick, 2026-11-20 and 2026-11-21); `WSZ-1` is provisional; every measured figure is unset. Last ruling recorded: 2026-12-05 (`WSZ-8` amended: K is derived from the protocol).** Nothing here is built. This is the running record of the round, opened 2026-11-20, that puts one link layer below messages for every connector. The cell layout and the receive-state table that implement these rulings are in [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md), a draft for adversarial review.

**Identifier family:** `WSZ-`, registered at birth (rule 194) in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2. `WSZ-0`–`WSZ-8` are the rulings below. `CBS-` identifiers are [`COVER_BY_SHAPE.md`](COVER_BY_SHAPE.md)'s.

## The test every decision is checked against (Rick, 2026-11-21)

"p2p must always be trustless, and atomic to our local node; our local node is the only thing we control, and therefore the only thing we can 'trust'."

For this layer: every limit is computed from local facts (our caps, our clock, our budget) and fixed at the moment something is admitted. Nothing afterwards adjusts to how the peer behaves, and no rule ranks peers against each other by behaviour.

## Ruled — RULED 2026-11-20 and 2026-11-21 (Rick)

### WSZ-0. Where the cutting lives — RULED 2026-11-20 (Rick)
One link layer below messages, shared by every connector. A cell has a small header (message id, flags, length). Levin's header shrinks to a message header sent once, at the head of each message. No connector cuts its own way. Tor does what Tor does beneath it.

Rick: "I do not want to do a different method for each connector, and TOR does what tor does, that's fine. Yes, we are building a layer of our stack, and it is a unified layer."

### WSZ-1. The largest cell a reader accepts — RULED 2026-11-21 (Rick, provisional)
The cell header's length field is two bytes, so no cell exceeds 65,535 bytes. The limit is structural. Senders choose smaller sizes from the texture run; that choice is policy, not wire.

Provisional: "pending the CPU tests, though I think it will be fine." The test owed is the cost of many small cells (header and record per cell) at the sizes the texture run suggests.

### WSZ-2. What entitles a reply — RULED 2026-11-21 (Rick)
A request id on the wire. The requester puts an id on each request; the reply's opening cell names it. The session keeps a table: id, expected reply command, largest size, deadline.

- An id is a counter per session and direction.
- The entitlement is consumed at the reply's opening cell. A second reply to the same id is refused.
- An unknown id closes the session.
- The handshake and timed sync use the same mechanism.
- No cancel message for now.

Not settled, in [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md): the late reply. Lean: the session remembers expired ids for a bounded time and reads and drops their replies, so an honest slow peer is not closed.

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

Not settled, in [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md): whether a refusal is signalled to the sender.

**Amended 2026-11-28 (Rick): "drop the shared pool."** A shared pool that refuses peers while this node's own sends continue marks those sends ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §6, item 8), the fault the mempool owner removed from its lanes (#1581, `POOL_OWNER_ROUND.md` A1). So there is no shared pool for messages peers start: each session's share is its own bound, a new opening is refused only when its own session's share is full, and no figure shared across sessions refuses anyone. This node's own traffic has no priority over a peer's. The node-wide byte total is the share times the session ceiling: a consequence, not a separate figure. The bullets above read with this amendment: "the second pool is full" is a session's own share.

### WSZ-5. The clock for an unfinished message — RULED 2026-11-21 (Rick)
One deadline per message, fixed at admission.

- It is computed from the declared length at a floor rate, plus an allowance. Bytes arriving do not extend it.
- A second fixed deadline, also set at admission, requires something to follow the opening cell. It is a deadline, not a measure of pace.
- Neither clock runs while this node is the one not reading (the session's existing rule for its invoke deadline, `rust/shekyl-p2p-session/src/session.rs:306-315` at `ca7085028a`).
- A reply uses its request's deadline. What happens to the session stays with the owner.
- An expired peer-started message closes the session.

Rejected: a per-interval progress rule. It makes this node's state depend on another node's pace (the test above); it misjudges honest slow peers; an attacker sidesteps it by dripping at the floor rate; and it lets an on-path adversary close honest sessions by delaying one interval.

Figures (floor rate, allowance, second-cell deadline) come from the texture run and the platform tests.

### WSZ-6. How many messages a session may have open — RULED 2026-11-21 (Rick)
A protocol constant K, per connection and direction, the same for every node. "It's the first, per connection."

- At most K peer-started messages may be unfinished at once on one connection in one direction.
- Replies are not counted. They are bounded by this node's own request table; a reply's message id is its request id, and a flag in the cell header says which kind the id is.
- A message that fits in one cell never counts.
- Opening one more than K closes the session. Reusing an id while its message is unfinished closes the session.
- A sender with more than K ready queues the rest itself.

Rejected: a node-wide total divided by the connection count. A peer cannot know it, and probing it would reveal the connection count. The node-wide bound is in bytes (WSZ-4).

K's value comes from the texture run. **Amended 2026-12-05 (`WSZ-8`):** K is derived from the protocol.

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

Open for the observer test: the speed-up curve's figures; the lone message on an idle link (`CBS-E3`, filler); the short last cell of a burst (`CBS-E5`).

### WSZ-8. Order of work — RULED 2026-11-21 (Rick)
Design now, build beside the texture run, figures provisional. "yes, a and this order is fine."

1. #1489 lands as the interim bound.
2. The design goes into the repo as a draft PR: the rulings, the cell layout and the receive-state table. A second agent attacks it.
3. The build follows in slices, none needing a measured figure: the cell codec; the receive side (admission, pools, deadlines); request ids through the session and chain sync; the send scheduler; the deletions (Levin's fragment code, both packet limits, `SEND_QUEUE_BYTES`). Each figure is a named constant marked provisional, with the measurement that settles it and a release-checklist line.
4. The texture run proceeds on alpha.12 unchanged: the "before" reading. It sets the piece size, the speed-up curve, K and the floor rate.
5. The CPU and platform tests run on the built layer. They set F, the pools and the session share, and clear WSZ-1's provisional mark.
6. The texture run is repeated on the new wire: the "after" reading against the pass mark (`CBS-E5`), which also decides filler (`CBS-E3`).
7. The Noise flip's rehearsal and flag day follow, on the final wire.

**Amended 2026-12-05 (Rick): "yes."** K is derived from the protocol, not from the texture run. The `CBS-E1` captures see encrypted bytes per connection, never messages, so no capture can count messages in flight; step 4 listing K among the texture run's figures was the design agent's error. K is the most peer-started messages longer than one cell that one session legitimately has unfinished at once in one direction, from the protocol's own concurrency: the messages a peer sends unasked, the relay's among them. What `WSZ-6` does not count does not set it: chain sync's requests are one cell each, and their replies are bounded by this node's own request table. The "after" run (step 6) checks it. `CBS-E1`'s tables ([`cbs_e1_link_texture_20261120.md`](../benchmarks/cbs_e1_link_texture_20261120.md), results 2026-12-05) give the piece size and the floor rate, and the speed-up curve up to 185 transactions an hour, a quarter of the design load; the rest of the curve comes from the "after" run with the load generator fixed. Steps 4 and 6 read with this amendment.

Effect on cover by shape: `CBS-E6` and `CBS-E7` are answered by cells, interleaving and K. `CBS-E2` stands (a relay validates a whole transaction before forwarding). `CBS-E3` and `CBS-E5` wait for step 6.

## Open

Nothing in the walk. [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §6 lists eight points for review.
