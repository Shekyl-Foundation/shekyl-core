# Link layer: cell layout and receive-state table (draft 2, 2026-12-06)

**Status: OPEN — draft 2 (2026-12-06), brought up to the rulings of the §6 walk.** The cell codec is built in `rust/shekyl-link` (slice 1, as of 2026-12-07, #1654; [`LINK_LAYER_SLICE_1_BRIEF.md`](LINK_LAYER_SLICE_1_BRIEF.md)); the receive side is not, and no figure is set. It implements rulings `WSZ-0` to `WSZ-7` of [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md) with their amendments and adds nothing to them. Draft 1 (2026-11-21) left eight points open; Rick ruled them on 2026-12-06 (§6). Read at dev `736a8eacc3`; the file and line citations are at that commit.

Order of work is ruled (`WSZ-8`, Rick, 2026-11-21): #1489 lands as the interim bound; this design goes to the repo as a draft PR; the build follows in slices with provisional figures; the texture run on alpha.12 is the "before" reading; CPU and platform tests set the measured figures; the texture run is repeated on the new wire; the Noise flip follows on the final wire.

## 1. What it replaces

- Levin's 29-byte header on every frame: an 8-byte signature, an 8-byte length, a response flag, command, return code, flag word and version (`rust/shekyl-levin/src/header.rs:92-105`, `BucketHead`).
- The fragment mechanism: one buffer per session, no id (`rust/shekyl-levin/src/reader.rs`, `fragment.rs`).
- Both packet limits and `SEND_QUEUE_BYTES`.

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
6. A message of the same command is already Open: close, whether or not this cell carries `LAST`. A one-cell message does not stay Open, and it still closes the session while one of its command is unfinished (`WSZ-6`, amended 2026-12-07). K, the most peer-started entries one session holds at once, is the number of peer-started commands whose cap exceeds what one cell carries.
7. The session's share cannot cover `declared`: close.
8. Otherwise charge `declared`, set the total deadline and the second-cell deadline, enter Open.

**`OPEN` with `REPLY`**

9. The id is in the request table: the command must be the expected reply and `declared` at most the entitled size, else close. Consume the entitlement. Lower the charge made at request time to `declared`. The deadline is the request's. Enter Open.
10. Otherwise: close. An id that is not in the table, an expired one included, entitles nothing.

**A cell without `OPEN`**

11. The id is Absent: close.
12. The id is Open: append. More bytes than `declared`: close. On `LAST` with fewer bytes than `declared`: close. On `LAST` with exactly `declared`: deliver the message with its charge attached and remove the entry.

**Clocks** (neither runs while an owner holds the session's permit)

13. A peer-started entry passes its second-cell or total deadline: close.
14. A request's deadline passes before its reply has been delivered, whether the reply opened or not: close (closed on expiry).

**Release**

15. The owner drops a delivered message: release its charge.
16. The session ends: release everything.

**Before the handshake completes,** only the handshake command is admitted, at its own derived cap (`CAP_HANDSHAKE`, `rust/shekyl-levin/src/ingress.rs:121`). This replaces the 256 KiB pre-handshake limit.

## 6. Draft 1's open points — RULED 2026-12-06 (Rick)

Draft 1 left eight points open for review. Rick walked them on 2026-12-06; the record, with the reasons, is [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md), *The layout's §6 walk*.

1. **Refusal signal (`WSZ-4`).** Fell away with item 3: nothing is refused any more, so nothing is signalled (2026-12-06).
2. **Id width.** **RULED 2026-12-06:** 4 bytes. Ids never wrap in practice, so no rule has to tell an old id from a new one; 2 bytes would save under 1 % of a link's bytes and let a late reply aim at a newer request.
3. **One-cell messages and the share.** **RULED 2026-12-06:** the share is a protocol figure, the same on every node: the largest message a peer may start, plus room for its one-cell messages. A peer past its share is closed (transition 7), as a second unfinished message of one command closes it (transition 6); an honest peer never reaches it. Amends `WSZ-4`.
4. **What the charge counts.** **RULED 2026-12-06:** wire bytes, the message's `declared` length. Decoding's extra memory is a derived upper-bound multiple per command, with a test that decodes each command's largest legal message; the multiple sets node-wide memory, never the share.
5. **Discarding and K.** Closed by item 3 (2026-12-06); items 6 and 7 then deleted Discarding.
6. **A reply whose deadline passes mid-flight.** **RULED 2026-12-06:** the session closes (transition 14), as a missed deadline on a message the peer started does (transition 13). Amends `WSZ-5`.
7. **The expired list.** **RULED 2026-12-06:** deleted, with Discarding. A reply to an id not in the request table closes (transition 10).
8. **A full pool marks this node's own sends (`WSZ-4`).** **RULED 2026-11-28:** "drop the shared pool". Each session's share is its own bound; nothing shared across sessions refuses anyone, and this node's own traffic has no priority over a peer's.

## 7. Types, not bare integers

Levin's caps are bare `u64` values compared with `min`, with `u64::MAX` standing for "no cap" (`rust/shekyl-levin/src/ingress.rs`, `ingress_payload_cap`; `reader.rs`, `limit_for`). That shape is the C++ one carried over. The link layer does not repeat it:

- `Declared`, `Cap` and `Charge` are distinct types. A `Declared` becomes a `Charge` only through admission, which takes the command's `Cap` and the session's share.
- No value means "unlimited". Every command has a `Cap`; a chain-state cap is supplied, never defaulted.
- A delivered message owns its `Charge`, and dropping it is the release (rule 118), so a charge cannot be leaked or released twice. That drop is the receive side's (slice 2). Slice 1's `Charge` holds the declared length, is not `Clone`, and has no constructor; it does not release.

## 8. What the receive side waits on

The receive side (slice 2: admission, the share, the deadlines) waits on the cap census. K is ruled (`WSZ-6`, amended 2026-12-07): one unfinished peer-started message per command, its value counted at compile time from the command table, so it moves with the census on its own.

- **The cap census** ([`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md), 2026-12-06; [`CAP_DERIVATION_BRIEF.md`](CAP_DERIVATION_BRIEF.md)): every cap a message may be sent under derived from Shekyl's own figures, each with a const assertion tying it to its derivation. The share is the largest of them plus room for one-cell messages, so it cannot be set before them.

Not in this draft: the send-side scheduler's speed-up curve, every measured figure (F, the share, deadlines, piece size), and the command table's request and reply pairing, which is mechanical.
