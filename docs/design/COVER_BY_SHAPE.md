# Round 0: cover by shape — 2026-11-19

**Status: OPEN for the stem carrier only (`CBS-E5`, and `CBS-E6` for large transactions on it) — Round 0 (Rick). The pace is CLOSED: removed on every connector on `BA-T58`'s reading (2027-01-01), with `CBS-E2` and `CBS-E3`, which were about its spread (2027-01-02). `CBS-E6` is open for one question, large transactions on the carrier, which the carrier's test `BA-T69` answers (Rick, 2027-01-02). The direction in §2 was ruled on 2026-11-19, and `CBS-E1` and `CBS-E4` on 2026-11-20; `CBS-E7` was closed on 2026-12-24. Last ruling recorded: 2027-01-02 (the carrier is kept and tested on nodes with Tor off; once it passes, every node runs it; `CBS-E6` is reopened for large transactions on it); before it, 2027-01-01 (the send pace is removed on every connector).** The pieces of §4 are built as the link layer's cells and turns ([`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md), `WSZ-7`, amended 2027-01-01); the pace was built and then removed. The carrier of the volume build is in the tree, off unless its testnet flag is set (`CBS-E5`). Read at two commits of this repository: `88864d06`, the head of PR #1431's branch on 2026-11-19, and `d86ef32f` on `dev`; the file and line citations in §3 are at those commits unless an item names another. This is a second approach to wire-observer cover, beside the volume build of #1431, which is held and then closed unmerged, its branch kept (`CBS-E4`).

**Identifier family:** `CBS-`, registered at birth (rule 194) in [`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2. `CBS-R1`–`CBS-R6` are the rulings of §2; `CBS-E1`–`CBS-E7` are the decisions of §6, of which `CBS-E1` and `CBS-E4` are ruled, `CBS-E2`, `CBS-E3` and `CBS-E7` are closed, and `CBS-E5` and `CBS-E6` are open for the carrier.

## 1. The idea (Rick)

A link has an ordinary texture: small messages, irregularly spaced. A transaction is the one thing that does not fit, because it leaves as one large lump. Cut every transaction into pieces the size of ordinary messages and let them out at an ordinary pace. The link then looks somewhat busier for a moment, and there is no object for a watcher to find.

Rick: "If a transaction (or part of one) is indistinguishable from the rest of the traffic, it essentially hides all of the things at minimal extra cost."

## 2. What is ruled — RULED 2026-11-19 (Rick)

- **`CBS-R1` — the goal is shape, and shape is count-agnostic.** Count-denial is a volume metric and is not a requirement here. This supersedes the goal #1431 states in its `TOR_COVER_POSTURE.md` §1, "a watcher must never be able to tell that a stem was sent", and [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §31.2's reading of count-denial as a free win.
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
9. **Clearnet's record layer encrypts record lengths** ([`P2P_TRANSPORT_LAYER.md`](P2P_TRANSPORT_LAYER.md), the record layer).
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

1. Every transaction message, stem or broadcast, leaves as pieces of ordinary size at an ordinary pace.
2. Nothing else is added: no windows, no cadence, no carrier, no padding, no upload floor, no opt-out.
3. Whether a quiet link also needs filler is decided by measurement.

## 5. What the volume build got wrong, for the record

- It capped stem capacity at about the network's whole design load.
- It marked the two stem links to any watcher, and told each successor it was one.
- Its cost was fixed and its benefit unmeasured.
- It coupled cover rate to stem delay, and stem delay to the embargo.

## 6. Decisions — `CBS-E1` and `CBS-E4` RULED 2026-11-20; `CBS-E7` CLOSED 2026-12-24; `CBS-E2`, `CBS-E3` CLOSED 2027-01-02 with the pace; `CBS-E5` OPEN for the carrier; `CBS-E6` OPEN for large transactions on the carrier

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

#### The in-daemon record — DEFERRED 2026-11-20 (Rick)

A record written by the daemon, one line per message with its command, is built only if the host capture leaves a question that needs message names. Reopening criterion: the record of the run names such a question. No code symbol exists for it. If it is built, two answers are already ruled:

- **Its own feature switch.** The existing measurement build also lifts the Tor silence gap to 120 s and puts transaction identifiers on the relay's debug lines, so a node on it does not behave like a release node.
- **A small crate that the connectors depend on only under that switch.**

What was read for it stands as fact (dev `ac63d95d`):

- The existing message-size record is on clearnet sessions only (`shekyl-clearnet`, `sizes.rs`) and keeps a command's class, not its name. It writes one line per cell, and a message's cell carries the message's id, so interleaved messages are told apart (Rick, 2026-12-25); a dummy belongs to no message, and its line has no id (Rick, 2026-12-26). UPDATE 2026-12-25: the record is in the copy under both connectors (`shekyl-capped-stream`, `sizes.rs`), and each line names its connector. Ruled 2026-12-25 (Rick): a line carries the command's class and never its name, and a transaction message's line does not say stem or broadcast.
- Its time stamp for a sent message is taken when the writer takes the message off the session's queue (`shekyl-capped-stream`, `copy.rs`), which is neither the time it was queued nor the time the write returned. A future record carries all three.

### `CBS-E2` — does a relay wait for the whole transaction? — CLOSED 2027-01-02, with the pace

- **Closed.** The link hands a relay whole messages, so each hop collects and verifies before it forwards: (a), as built. With no pace, a transaction's cells cross a hop in milliseconds (`CBS-E5`'s table: 1 to 3 ms up to 100 kB on an idle link), so collecting adds no spread to re-derive the embargo for. The stem carrier's wait is another matter, and is `CBS-E5`'s.

- **Problem.** If each hop collects all pieces before forwarding, a hop adds about the spread (roughly a second), and the embargo grows by roughly four minutes a fire.
- **Options.** (a) Collect, verify, then forward. (b) Pass pieces on as they arrive.
- **Wargame of (b).** A relay forwards bytes it cannot verify, so junk travels a stem's length at no cost to the sender; and a node cannot record or embargo a transaction it has not yet identified.
- **Recommendation.** (a), with the embargo re-derived.

### `CBS-E3` — filler on a quiet link — CLOSED 2027-01-02, with the pace

- **Closed.** `BA-T58` read cells and turns with no filler, and the pace was removed on that reading with none added. A node's own stem on clearnet is the carrier's (`CBS-E5`), whose windows are its own filler.

- **Recommendation.** None by default. Run the pass mark with pieces on; add filler only if it fails, and then as a lone dummy of real size on a uniformly drawn outgoing connection, dropped by the receiver.

### `CBS-E4` — PR #1431 — RULED 2026-11-20 (Rick): held, then closed with a pointer to the salvage PR; its branch is kept

- **Ruling.** #1431 stays held and is then closed unmerged, with a pointer to the salvage PR. Its branch is kept.
- **The salvage PR carries** what does not depend on windows: the uniform own/relayed timer (once sent, a node's own transaction draws the embargo a relayed one draws; `DAEMON_RELAY_PRIVACY.md` §92.5c item 3) and the stem recorded when its write lands.
- **The salvage PR does not carry** the `local_observer_visibility` reading or the `CoverClass` deletion. Only cover reads them, and `dev`'s cover code is due to be removed whole when the shape build lands.

### `CBS-E5` — the pass mark — OPEN

- **Recommendation.** TRC-1's own-against-other test, per connector, at 0.1 s, 1 s and 10 s, on a node with no Tor relay. Thresholds to be ruled. The keep-or-drop draft is revised to match.

Ruled beside it with the send scheduler (Rick, 2026-12-24; `WSZ-7`, amended 2026-12-24). Each is judged by the "after" texture run, on the new wire:

- **What the run judges.** The scheduler's three provisional figures: the cell length (`SEND_CELL_LEN`), the starting rate (`START_RATE`) and the doubling time (`DOUBLING`). Every cell a node sends is one length, a message's last included, so no short cell marks where a message ends.
- **Jitter: none, with a reopening criterion.** Rick: "I'd like to avoid jitter by having a natural cadence that does the job, so agree, add jitter only if necessary AND it actually provides value." Every message on a session is a train of equal pieces, blocks and sync included, so a train by itself is not a transaction's mark. Jitter is reopened only when both hold: this test still separates sends from other traffic on spacing, and a measured trial shows jitter removes that separation.
- **The carrier: kept, marked for revisit.** Rick: "For now, I'm likely to say keep it but mark it as something we need to revisit if it is no longer providing value." The stem carrier of the volume build keeps its timing and its length on covered links; its window is 20 cells of the send length in one piece ([`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §42). The "after" run read encrypted clearnet with the carrier off; whether the carrier stays was ruled on 2027-01-02 (below): it is kept, and tested on nodes with Tor off.
- **Block propagation time, and what the pace is for.** Rick, 2026-12-24: "it's not a pass mark, it's a goal. And you mentioned that slowing down was the goal - but it isn't, it's SHAPE, not speed or volume." The scheduler is for shape: every message leaves as same-size cells taking turns, so a transaction's pieces look like the link's other traffic. Delay is a cost of the pace and never its purpose; slowing the network makes each movement more distinct (`CBS-R4`). Blocks have no exemption from the pace: an unpaced class would mark itself, and blocks would stop covering transactions. More orphaned blocks help a miner who withholds, so a block's delay is a security question. **The goal:** pacing adds as little as it can to a block's propagation, aiming for no more than about 2 % of the block time across the network for a full block's announcement. `START_RATE` is the first build's provisional figure, not a setting to defend. The "after" run looks for the fastest pace that keeps the shape: it reads this section's watcher's test at several starting rates, one of them no pace at all (same-size cells and turns only), and each reading reports block propagation beside the watcher's figures. If shape holds with no pace, the pace is removed. Otherwise the fastest rate at which a send no longer stands out is taken. Each rate is its own build of the measuring nodes; no production setting is added for a test. The per-hop delay, from an announcement's hand-over to the next node holding it whole, is read on the session harness, which counts as the rig for it.

  Read 2026-12-24 on the session harness, two nodes joined in memory on one machine, so the figure is the pace alone with no network in it (`a_block_announcement_crosses_a_hop_in_these_times` in `rust/shekyl-p2p-session/tests/sessions/send.rs`, which prints them). A link is idle when nothing has been sent on it for two seconds; busy when a 900 kB fluff notice and a 2 MB header reply were handed over one second before the block and are still leaving. The largest block is one at the compact-block cap of a tip with empty sections.

  | Block | Link | Before the scheduler | Paced, 2026-12-24 | No pace, 2027-01-01 |
  | --- | --- | --- | --- | --- |
  | 4,000 B | idle | 0.2 ms | 182 ms | 1 ms |
  | 9,834 B | idle | 0.1 ms | 485 ms | 3 ms |
  | 100,000 B | idle | 0.2 ms | 2,403 ms | 2 ms |
  | 4,027,573 B | idle | 7.6 ms | 7,436 ms | 26 ms |
  | 4,000 B | busy | 1.0 ms | 317 ms | 2 ms |
  | 9,834 B | busy | 1.9 ms | 712 ms | 2 ms |
  | 100,000 B | busy | 1.0 ms | 2,894 ms | 15 ms |
  | 4,027,573 B | busy | 6.3 ms | 7,209 ms | 127 ms |

  The 9,834 B row is a full block's announcement with no transactions attached: 138 B of header and count and 303 transaction ids of 32 B. Against the goal, 2 % of the 120 s block time is 2.4 s, which at 485 ms a hop on idle links is five hops.

  With the pace, the largest block is no slower on the busy link because that link's backlog was a second old when the block joined it, and the rate had doubled. Before the scheduler a message left in one write, so the first column is the harness's own time.

- **Ruled 2027-01-01 (Rick, `BA-T58`): the pace is removed on every connector.** The "after" run read the pace against no pace on Tor and on clearnet (`docs/benchmarks/ba_t58_cover_reading_20261228.md`, #2128). Same-size cells and turns stay, and no faster pace is run. `START_RATE` and `DOUBLING` are deleted; `SEND_CELL_LEN` stays provisional until the CPU and platform tests (`WIRE_SIZE_SYSTEM.md`, `WSZ-8` step 5). The last column of the table above is the same test on the tree with no pace, one reading on the same kind of harness; it is whole milliseconds, as the test prints them. The carrier, and so `CBS-E5`, are not ruled by this.
- **Ruled 2027-01-02 (Rick): the stem carrier is not deleted.** `BA-T58` ran with the carrier off in both builds, so it did not judge it. When Tor is unavailable for any reason (off, blocked, or the network down), clearnet is the fallback, and it must have real protection. This replaces "if it passes without the carrier, the carrier goes". The carrier is tested on nodes with Tor off, with this section's pass mark; if it fails, a replacement is owed before mainnet, and it is never deleted without one. It gates mainnet, not alpha.14. DUMMY cells and the staging class stay.
- **Ruled 2027-01-02 (Rick, addendum): every node runs the carrier**, not only nodes with Tor off. If only Tor-off nodes ran it, their stem peers could tell, and would know that a stem from such an address may be its own. Once the carrier passes its test, it is on by default on every node with clearnet connections, mainnet included, with no switch to turn it off. `CBS-R6` stands: it is best effort under the operator's upload limit. It stays off in alpha.14; nothing ships with it on until it has passed.

### `CBS-E6` — large transactions — OPEN for one question (Rick, 2027-01-02): large transactions on the carrier

- **Closed for the pace, 2027-01-02.** With no pace, a large transaction is more cells in milliseconds, not a longer spread (`CBS-E5`'s table: 26 ms for the largest block on an idle link). What `BA-T58`'s watcher still finds on clearnet is a transaction's size, not its spread.
- **Open for the carrier.** The carrier sends a stem notice a window at a time, one window a cadence. A modal transaction's notice fits one window, one of 8 inputs three, one of 22 inputs eight, so a large transaction crosses a covered hop over several cadences. Whether a watcher can tell it, and how often its embargo fires early, is answered by the carrier's test `BA-T69`, which reads own sends of two or more windows apart from one-window sends.

### `CBS-E7` — one fragmented message at a time per session — CLOSED 2026-12-24, by cells and turns

- **Closed.** Both options are built, in the link layer. Every cell carries its message's id, so messages interleave on a session: open messages take turns, a cell each, one unfinished message a command ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §5 and §8). The pace rises with the age of the link's own backlog ([`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md), `WSZ-7`, amended 2026-12-24). A link is not held to one transaction a spread. Whether the dependence of the pace on load is readable is `CBS-E5`'s to judge. What was weighed:

- **Problem.** Two fragmented messages cannot interleave on a session (§3 item 12). If every transaction is spread over about a second (a provisional consequence of the first figures, not an aim), a link carries about one transaction a second each way. That is about five times the design load, but it is a ceiling, and `CBS-R4` rules against slowing the network.
- **Options.** (a) Fragments carry a message identifier, so trains interleave. (b) The pace shortens as the queue grows: a busy link does not need the spread, because its own traffic is the cover.
- **Not yet recommended.** (a) changes the fragment header and the reader's one buffer, and makes the bound on incomplete messages per peer a count as well as a size. (b) changes no wire format, but makes the spread depend on load; whether that dependence is itself readable is a `CBS-E1` question.

## 7. Wargame

| Attack | What the watcher uses | Under this design |
| --- | --- | --- |
| Lump size at 100 ms (TRC-1) | 14 KB in one slot | Closed if no slot holds more than an ordinary message. To be measured. |
| Busier second | More bytes in a second than usual | Reduced: over 1 % of ordinary seconds already carry as much. Open on quiet links (`CBS-E3`). |
| Swell out of silence | The originator sends before it receives | Reduced to the "busier second" case. |
| Train of pieces | Regular spacing of equal pieces | Open, for `CBS-E5` to judge: every message is a train of equal cells at one pace, blocks and sync included, and there is no jitter unless the test shows it is needed and that it works. |
| Stem link marked | Steady traffic on two links | Closed: nothing is steady. |
| Successor learns its role | Dummy windows arriving | Closed: nothing is sent unless a stem is. |
| Watcher on two nodes | Compares both ends of a link | Unchanged. Stated limit; Dandelion++ does not claim it either. |
| Malicious successor | Reads the stem flag | Unchanged. Dandelion++'s own floor. |
| Junk fragments | Sends pieces that never complete | Needs a bound on incomplete transactions held per peer. The per-train bound is built (`PWD-B12`, 2026-11-20): an unfinished train holds less than one inner message its command admits. A bound across trains, and on one fragment's own size, is not. |

## 8. Not yet read

Message sizes by type; the embargo derivation re-run at a one-second hop spread; I2P's and Nym's current specifications.
