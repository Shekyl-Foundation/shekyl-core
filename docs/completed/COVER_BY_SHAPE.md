# Round 0: cover by shape — 2026-11-19

**Status: CLOSED-as-record 2026-12-31 (Rick, `BA-T58`).** The round is closed: the pace is removed, the stem carrier is deleted whole, and `CBS-E2`, `CBS-E3`, `CBS-E5` and `CBS-E6` are answered (§6). It reopens only on a cheap, clear gain or a new kind of watcher. What a watcher can and cannot see is stated once, for users, in [`USER_GUIDE.md`](../USER_GUIDE.md), "What someone watching your connection can see". What stays built: every message a node sends leaves as cells of one length (`SEND_CELL_LEN`, provisional until the CPU and platform tests), and open messages take turns a cell each ([`WIRE_SIZE_SYSTEM.md`](../design/WIRE_SIZE_SYSTEM.md), `WSZ-7`; [`LINK_LAYER_LAYOUT.md`](../design/LINK_LAYER_LAYOUT.md) §8). Read at two commits of this repository: `88864d06`, the head of PR #1431's branch on 2026-11-19, and `d86ef32f` on `dev`; the file and line citations in §3 are at those commits unless an item names another. This was a second approach to wire-observer cover, beside the volume build of #1431, which was held and then closed unmerged, its branch kept (`CBS-E4`).

**Identifier family:** `CBS-`, registered at birth (rule 194) in [`IMPLEMENTATION_INDEX.md`](../design/IMPLEMENTATION_INDEX.md) §2. `CBS-R1`–`CBS-R6` are the rulings of §2; `CBS-E1`–`CBS-E7` are the decisions of §6: `CBS-E1` and `CBS-E4` ruled, `CBS-E7` closed 2026-12-24, and `CBS-E2`, `CBS-E3`, `CBS-E5` and `CBS-E6` answered 2026-12-31. The family is closed with the round.

## 1. The idea (Rick)

A link has an ordinary texture: small messages, irregularly spaced. A transaction is the one thing that does not fit, because it leaves as one large lump. Cut every transaction into pieces the size of ordinary messages and let them out at an ordinary pace. The link then looks somewhat busier for a moment, and there is no object for a watcher to find.

Rick: "If a transaction (or part of one) is indistinguishable from the rest of the traffic, it essentially hides all of the things at minimal extra cost."

## 2. What is ruled — RULED 2026-11-19 (Rick)

- **`CBS-R1` — the goal is shape, and shape is count-agnostic.** Count-denial is a volume metric and is not a requirement here. This supersedes the goal #1431 states in its `TOR_COVER_POSTURE.md` §1, "a watcher must never be able to tell that a stem was sent", and [`DAEMON_RELAY_PRIVACY.md`](../design/DAEMON_RELAY_PRIVACY.md) §31.2's reading of count-denial as a free win.
- **`CBS-R2` — what is protected is who originates a transaction, not the transaction.** Every node carries every transaction eventually. The originator is the one node that sends it before receiving it.
- **`CBS-R3` — universal.** The mechanism works on Tor, encrypted clearnet, I2P and possibly Nym. The relay shapes; connectors carry; nothing is derived from one transport's framing.
- **`CBS-R4` — no slowing the network.** Volume cover slowed the network and capped how much could stem, which made each movement more distinct. Real traffic is the cover. **A stem leaves at once** (Rick, 2026-11-20): it is never held for a timer or a slot, and its pieces start leaving when it arrives.
- **`CBS-R5` — break the big package up; do not pad the small ones.** No padding unit.
- **`CBS-R6` — cover is best effort under an operator's upload cap** (ruled earlier the same day, on #1431).

## 3. What the code and data show

1. **TRC-1's watcher scored bytes per window on the guard connections** ([`trc1_guard_connection_20261112.md`](../benchmarks/trc1_guard_connection_20261112.md) §5). Share of the node's own sends above the other windows' 99th percentile: 82.6 % at 0.1 s, 3.2 % at 1 s, 6.2 % at 10 s. The transaction was exceptional only at 100 ms.
2. **The same table's ranking figure stayed high** (AUC 0.93 at 1 s, 0.82 at 10 s). A window holding a transaction still ranks above a typical window. So the data shows "not exceptional at one second", not yet "indistinguishable".
3. **That reading is one node with a Tor relay on a quiet testnet.** A node without a relay has quieter links.
4. **A stem leaves at once on an uncovered session; a broadcast waits for its link's random flush timer** (mean 2.5 s outbound, 5 s inbound; `shekyl-relay` `graph/mod.rs:909`).
5. **Every broadcast goes to every peer except its source** (`graph/mod.rs:924`).
6. **Stem successors are drawn only from sessions this node dialed** (`graph/stem_draw.rs:127`). Stems travel dialer to listener. On average a node is the successor of two peers; a node with no inbound connections relays no stems.
7. **Nothing announces a successor choice.** A node learns it only when a stem arrives. #1431 gives it away: the receiving peer sees the windows.
8. **The wire code already builds fragments** (`shekyl-levin`, `fragmented_notify`), and each session's send queue takes separate items that other traffic can interleave with.
9. **Clearnet's record layer encrypts record lengths** ([`P2P_TRANSPORT_LAYER.md`](../design/P2P_TRANSPORT_LAYER.md), the record layer).
10. **Each second of per-hop wait cost about four minutes of embargo** in #1431's derivation. Dev's figure is about 8.5 minutes a fire; #1431's is about 27.
11. **Block notices and timed syncs are regular and small** (about every 120 s and 60 s per link). Their sizes, and the texture of a link generally, are not measured.
12. **How fragments reassemble today** (`shekyl-levin`, `fragment.rs` and `reader.rs`, read at dev `ac63d95d`):
    - The builder cuts one message into fragments of one equal size and zero-pads the last. Unequal or unpadded pieces need a builder change (`CBS-R5`).
    - The reader takes a fragment body of any length, so it needs no change for unequal pieces.
    - Each session has one reassembly buffer. A begin flag restarts it, so two fragmented messages cannot interleave on one session, and a second begin discards the first message's pieces.
    - Ordinary messages can arrive between fragments: the buffer is kept across them.
    - The buffer is bounded only by the session's packet limit, 100 MB after the handshake, and by no time limit. Nothing bounds how long an incomplete message is held (the "junk fragments" row of §7).
    - A fragment's header carries flags and a length, and no message identifier.

## 4. The design in outline

1. Every message, stem or broadcast, block or sync, leaves as cells of one length, and open messages take turns a cell each. A cell leaves when the socket takes it: there is no pace (removed 2026-12-31, `CBS-E5`).
2. Nothing else is added: no windows, no cadence, no carrier, no padding, no upload floor, no opt-out.
3. No filler on a quiet link (`CBS-E3`, answered 2026-12-31).

## 5. What the volume build got wrong, for the record

- It capped stem capacity at about the network's whole design load.
- It marked the two stem links to any watcher, and told each successor it was one.
- Its cost was fixed and its benefit unmeasured.
- It coupled cover rate to stem delay, and stem delay to the embargo.

## 6. Decisions — `CBS-E1` and `CBS-E4` RULED 2026-11-20; `CBS-E7` CLOSED 2026-12-24; `CBS-E2`, `CBS-E3`, `CBS-E5`, `CBS-E6` ANSWERED 2026-12-31

### `CBS-E1` — measure the texture first — RULED 2026-11-20 (Rick): from outside the daemon

**Results, 2026-12-05:** [`cbs_e1_link_texture_20261120.md`](../benchmarks/cbs_e1_link_texture_20261120.md), with the reduced tables beside it.

- **Problem.** "Ordinary size" and "ordinary pace" are not known numbers.
- **Ruling.** The texture is read the way the watcher reads it: bytes on each connection over time, captured on the host, with no daemon change. Nothing for this is built in `shekyl-core`, and nothing lands in alpha.12's tree.
- **Universality.** The capture reads each connector's wire, so the texture is measured per connector. The rule derived from it is still one rule in the relay (`CBS-R3`), set by the connector where a transaction stands out most.
- **Not in scope:** piece size, pace, or any of `CBS-E2`–`CBS-E7`.

#### The capture

The tooling lives with the operational tooling, beside TRC-1's, not in this repository.

- **Headers only, both directions, no payload.** Each packet's time, size, direction and connection.
- **Clearnet:** the daemon's P2P connections.
- **Tor:** the daemon's loopback sockets to the local Tor client, and from the onion service's target port: one per peer session.
- **Tor, after Tor:** TRC-1's guard-connection sampler for the same hours.
- **Beside it:** host load, the capture's dropped-packet count, and the daemon's peer count, so the record shows the capture saw every session.

#### The run — starts on Rick's go, after alpha.12 ships

- Three alpha.12 release nodes with no Tor relay: one clearnet under the record layer, one Tor only, one both. Rick names the hosts.
- 72 hours. Recording starts with the run, and the record notes when the fleet reports synced.
- TRC-1's wallet send loop runs on one node and logs each send's time, with some hours at a higher rate.

#### The reducer's output, per connector and per link

- Bytes per window at 0.1 s, 1 s and 10 s, in the layout of TRC-1's table ([`trc1_guard_connection_20261112.md`](../benchmarks/trc1_guard_connection_20261112.md) §5).
- Burst sizes and the gaps between bursts. The record states how a burst is defined, and reports at two gap thresholds.
- The watcher's test on the logged sends: own-send windows against all others. This is the "before" reading for the pass mark (`CBS-E5`).
- Quiet hours and busy hours, reported separately.

#### Rules

- **Bytes over time, not packet sizes.** A host capture sees frames before the network card splits them, so a packet's size in the capture is not its size on the wire.
- **Raw captures never leave the host and are never committed:** they hold peer addresses. The reduced output names connections by a local index only. The captures are deleted once Rick accepts the record.
- **Register before reading.** The record under `docs/benchmarks/` fixes its definitions before any figure is read, as TRC-1's did.
- **The reducer has a test that can fail:** a fixture capture with known bursts.

#### The in-daemon record — DEFERRED 2026-11-20 (Rick); closed with the round 2026-12-31

A record written by the daemon, one line per message with its command, was to be built only if the host capture left a question that needed message names. None did, and it closes with the round; it reopens only with the round. No code symbol exists for it. If it is built, two answers are already ruled:

- **Its own feature switch.** The existing measurement build also lifts the Tor silence gap to 120 s and puts transaction identifiers on the relay's debug lines, so a node on it does not behave like a release node.
- **A small crate that the connectors depend on only under that switch.**

What was read for it stands as fact (dev `ac63d95d`):

- The existing message-size record is on clearnet sessions only (`shekyl-clearnet`, `sizes.rs`) and keeps a command's class, not its name. It writes one line per cell, and a message's cell carries the message's id, so interleaved messages are told apart (Rick, 2026-12-25); a dummy belongs to no message, and its line has no id (Rick, 2026-12-26). UPDATE 2026-12-25: the record is in the copy under both connectors (`shekyl-capped-stream`, `sizes.rs`), and each line names its connector. Ruled 2026-12-25 (Rick): a line carries the command's class and never its name, and a transaction message's line does not say stem or broadcast.
- Its time stamp for a sent message is taken when the writer takes the message off the session's queue (`shekyl-capped-stream`, `copy.rs`), which is neither the time it was queued nor the time the write returned. A future record carries all three.

### `CBS-E2` — does a relay wait for the whole transaction? — ANSWERED 2026-12-31: (a), as built

- **Problem.** If each hop collects all pieces before forwarding, a hop adds about the spread (roughly a second), and the embargo grows by roughly four minutes a fire.
- **Options.** (a) Collect, verify, then forward. (b) Pass pieces on as they arrive.
- **Wargame of (b).** A relay forwards bytes it cannot verify, so junk travels a stem's length at no cost to the sender; and a node cannot record or embargo a transaction it has not yet identified.
- **Recommendation.** (a), with the embargo re-derived.
- **Answered 2026-12-31, as built.** A relay takes a message when its last cell arrives, verifies the transaction, then forwards it: (a). With the pace removed a hop adds no spread of its own, so no embargo figure moves: the embargo is derived from declared transit, and no figure included a carrier wait.

### `CBS-E3` — filler on a quiet link — ANSWERED 2026-12-31: none

- **Recommendation.** None by default. Run the pass mark with pieces on; add filler only if it fails, and then as a lone dummy of real size on a uniformly drawn outgoing connection, dropped by the receiver.
- **Answered 2026-12-31 (Rick): none.** The stem carrier, the one sender of filler, is deleted whole. No node sends a dummy cell; one a peer sends is read and discarded.

### `CBS-E4` — PR #1431 — RULED 2026-11-20 (Rick): held, then closed with a pointer to the salvage PR; its branch is kept

- **Ruling.** #1431 stays held and is then closed unmerged, with a pointer to the salvage PR. Its branch is kept.
- **The salvage PR carries** what does not depend on windows: the uniform own/relayed timer (once sent, a node's own transaction draws the embargo a relayed one draws; `DAEMON_RELAY_PRIVACY.md` §92.5c item 3) and the stem recorded when its write lands.
- **The salvage PR does not carry** the `local_observer_visibility` reading or the `CoverClass` deletion. Only cover reads them, and `dev`'s cover code is due to be removed whole when the shape build lands.

### `CBS-E5` — the pass mark — ANSWERED 2026-12-31 by `BA-T58`: the pace is removed and the carrier deleted

- **Recommendation.** TRC-1's own-against-other test, per connector, at 0.1 s, 1 s and 10 s, on a node with no Tor relay. Thresholds to be ruled. The keep-or-drop draft is revised to match.
- **Answered 2026-12-31 (Rick), on `BA-T58`'s 48-hour stagenet run of a paced and an unpaced build.** "The pace does not lower the catch of own sends. It makes a transaction somewhat harder to tell from sync by size, but the catch test already ranks own sends against blocks and sync and does not improve. It costs up to about 2 s on a missing-transaction reply." The pace is removed: `START_RATE`, `DOUBLING`, `A_MAX`, the backlog's age, the cell interval and the sender's due time. A cell leaves when the socket takes it. Same-length cells (`SEND_CELL_LEN`) and turns between open messages stay. The stem carrier is deleted whole, with its lane, its waiting-queue bound and its rebind grace; the waiting queue and turns by source of #2127 stay. What the watcher caught is stated for users in [`USER_GUIDE.md`](../USER_GUIDE.md).

SUPERSEDED 2026-12-31: the send scheduler's rulings of 2026-12-24 beside this item (the three provisional figures the run would judge, the carrier kept for revisit, and the pace's per-hop times read on the session harness) are answered by the item above. Two of them stand: no jitter, reopened only when a measured trial shows jitter removes a separation the watcher's test still finds; and block propagation is a goal, not a pass mark, with no exemption for blocks from the cells and turns every message takes.

### `CBS-E6` — large transactions — ANSWERED 2026-12-31, as built

- A 97 KB transaction is about six times the modal one. Under this design it is simply more pieces over a longer spread. Whether that spread is itself a mark depends on `CBS-E1`'s numbers.
- **Answered 2026-12-31, as built.** A large transaction is more cells of the one length, taking turns with the link's other messages, and it leaves as fast as the socket takes them. `BA-T58`'s catch test ranked every burst by its size among its scores; a transaction's size is not given any other treatment.

### `CBS-E7` — one fragmented message at a time per session — CLOSED 2026-12-24, by cells and turns

- **Closed.** Option (a) is built, in the link layer. Every cell carries its message's id, so messages interleave on a session: open messages take turns, a cell each, one unfinished message a command ([`LINK_LAYER_LAYOUT.md`](../design/LINK_LAYER_LAYOUT.md) §5 and §8). Option (b), a pace that rose with the age of the link's backlog, was built and then removed (`CBS-E5`, 2026-12-31). A link is not held to one transaction a spread. What was weighed:

- **Problem.** Two fragmented messages cannot interleave on a session (§3 item 12). If every transaction is spread over about a second (a provisional consequence of the first figures, not an aim), a link carries about one transaction a second each way. That is about five times the design load, but it is a ceiling, and `CBS-R4` rules against slowing the network.
- **Options.** (a) Fragments carry a message identifier, so trains interleave. (b) The pace shortens as the queue grows: a busy link does not need the spread, because its own traffic is the cover.
- **Not yet recommended.** (a) changes the fragment header and the reader's one buffer, and makes the bound on incomplete messages per peer a count as well as a size. (b) changes no wire format, but makes the spread depend on load; whether that dependence is itself readable is a `CBS-E1` question.

## 7. Wargame

| Attack | What the watcher uses | Under this design |
| --- | --- | --- |
| Lump size at 100 ms (TRC-1) | 14 KB in one slot | Closed if no slot holds more than an ordinary message. To be measured. |
| Busier second | More bytes in a second than usual | Reduced: over 1 % of ordinary seconds already carry as much. On quiet links, no filler (`CBS-E3`, answered 2026-12-31): the figures a watcher reached are stated in `USER_GUIDE.md`. |
| Swell out of silence | The originator sends before it receives | Reduced to the "busier second" case. |
| Train of pieces | Regular spacing of equal pieces | Answered 2026-12-31 (`CBS-E5`): every message is a train of equal cells, blocks and sync included, leaving as the socket takes them; no pace and no jitter. |
| Stem link marked | Steady traffic on two links | Closed: nothing is steady. |
| Successor learns its role | Dummy windows arriving | Closed: nothing is sent unless a stem is; the carrier is deleted (2026-12-31). |
| Watcher on two nodes | Compares both ends of a link | Unchanged. Stated limit; Dandelion++ does not claim it either. |
| Malicious successor | Reads the stem flag | Unchanged. Dandelion++'s own floor. |
| Junk fragments | Sends pieces that never complete | Needs a bound on incomplete transactions held per peer. The per-train bound is built (`PWD-B12`, 2026-11-20): an unfinished train holds less than one inner message its command admits. A bound across trains, and on one fragment's own size, is not. |

## 8. Not read, and closed with the round

Message sizes by type; the embargo derivation re-run at a one-second hop spread (moot: no hop spread remains); I2P's and Nym's current specifications. None reopens the round on its own.
