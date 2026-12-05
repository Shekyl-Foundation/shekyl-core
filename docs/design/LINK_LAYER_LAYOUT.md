# Link layer: cell layout and receive-state table (draft 1, 2026-11-21)

**Status: OPEN — draft 1, for adversarial review (2026-11-21).** Nothing here is built and no figure is set. It implements rulings `WSZ-0` to `WSZ-7` of [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md) and adds nothing to them; where it had to choose, the choice is listed in §6 as open. Read at dev `ca7085028a`; the file and line citations are at that commit.

Order of work is ruled (`WSZ-8`, Rick, 2026-11-21): #1489 lands as the interim bound; this design goes to the repo as a draft PR; the build follows in slices with provisional figures; the texture run on alpha.12 is the "before" reading; CPU and platform tests set the measured figures; the texture run is repeated on the new wire; the Noise flip follows on the final wire.

## 1. What it replaces

- Levin's 29-byte header on every frame: an 8-byte signature, an 8-byte length, a response flag, command, return code, flag word and version (`rust/shekyl-levin/src/header.rs:92-105`).
- The fragment mechanism: one buffer per session, no id (`rust/shekyl-levin/src/reader.rs`, `fragment.rs`).
- Both packet limits and `SEND_QUEUE_BYTES`.

## 2. The cell

Every cell has the same 7-byte header.

| Field | Bytes | Meaning |
| --- | --- | --- |
| `length` | 2 | The whole cell, header included. At least 7. |
| `flags` | 1 | `OPEN`, `LAST`, `REPLY`, `DUMMY`. Any other bit closes the session. |
| `id` | 4 | The message this cell belongs to. |

- **`length` counts the header,** so no cell exceeds 65,535 bytes in all (`WSZ-1`). One cell then fits one clearnet record, whose body is also at most 65,535 (`rust/shekyl-p2p-transport/src/channel.rs:18`). The agreement comes from both using two bytes, not from one being derived from the other.
- **`OPEN`** marks a message's first cell, **`LAST`** its final one. A message in one cell has both.
- **`REPLY`** says `id` names a request the receiver sent, from the receiver's counter. Without it, `id` is from the sender's counter.
- **`DUMMY`** marks a cell whose body is discarded. The format allows it; whether one is ever sent is `CBS-E3`.
- **Floor (`WSZ-7`):** a cell without `LAST` carries at least F body bytes.

## 3. The message header

The body of an `OPEN` cell begins with 6 bytes, sent once per message.

| Field | Bytes | Meaning |
| --- | --- | --- |
| `command` | 2 | One of the closed command set (13 today). |
| `declared` | 4 | The payload length that follows this header, over all the message's cells. |

- **Requests need no extra field.** A request's `id` is its request id. The command table says which commands are requests and which command answers each.
- **Dropped from Levin:** the signature, the return code, the version and the response flag. The link is already authenticated where Noise is on, and the handshake carries the network's identity.

## 4. Receive states

One entry per id, per session and direction.

| State | Meaning |
| --- | --- |
| Absent | No entry. |
| Open | Admitted. Holds bytes received, `declared`, the charge and two deadlines. |
| Discarding | Refused. Cells are read and dropped until `LAST`. Holds a deadline, no buffer, no charge. |

A session also holds the request table (`WSZ-2`) and a bounded list of expired request ids.

## 5. Transitions

Checks run in the order listed. "Close" means close the session and release every charge it holds.

**Any cell**

1. `length` under 7, an unknown flag, or a body under F without `LAST`: close.
2. `DUMMY`: drop the cell. No state changes.

**`OPEN` without `REPLY` (a message the peer starts)**

3. The id is Open or Discarding: close.
4. The command is unknown, or is a reply command: close.
5. `declared` exceeds the command's cap (chain-state caps supplied by the session layer): close.
6. The cell lacks `LAST` and K entries are already Open or Discarding: close.
7. The session's share or the peer-started pool cannot cover `declared`: enter Discarding. With `LAST`, drop the cell and enter nothing.
8. Otherwise charge `declared`, set the total deadline and the second-cell deadline, enter Open.

**`OPEN` with `REPLY`**

9. The id is in the request table: the command must be the expected reply and `declared` at most the entitled size, else close. Consume the entitlement. Lower the charge made at request time to `declared`. The deadline is the request's. Enter Open.
10. The id is in the expired list: enter Discarding.
11. Otherwise: close.

**A cell without `OPEN`**

12. The id is Absent: close.
13. The id is Discarding: drop the cell. On `LAST`, remove the entry.
14. The id is Open: append. More bytes than `declared`: close. On `LAST` with fewer bytes than `declared`: close. On `LAST` with exactly `declared`: deliver the message with its charge attached and remove the entry.

**Clocks** (neither runs while an owner holds the session's permit)

15. A peer-started entry passes its second-cell or total deadline, Open or Discarding: close.
16. A request's deadline passes before its reply opens: move the id to the expired list, release the charge, tell the owner.
17. A request's deadline passes while its reply is Open: drop the buffer, release the charge, enter Discarding, tell the owner. The owner decides what happens to the session.

**Release**

18. The owner drops a delivered message: release its charge.
19. The session ends: release everything.

**Before the handshake completes,** only the handshake command is admitted, at its own derived cap (`CAP_HANDSHAKE`, `rust/shekyl-levin/src/ingress.rs:111`). This replaces the 256 KiB pre-handshake limit.

## 6. Open, for the reviewer to attack — OPEN (draft 1)

1. **Refusal signal (`WSZ-4`).** Rule 7 tells the sender nothing. A signal lets an honest sender stop sending cells that will be dropped; it also tells an attacker the pool is full.
2. **Id width.** Four bytes cost 4 bytes a cell and never wrap in practice. Two bytes would wrap and lean on the "not live" rule and on the expired list's time bound.
3. **One-cell messages and the pool.** Rule 7 drops a one-cell message when the pool is full. Requests are one cell, so a full pool also stops this node serving peers. Is that the right failure?
4. **What the charge counts.** `declared` is payload bytes. Decoding makes a second copy. Either the charge is a multiple of `declared`, or the pool's measured size absorbs the factor.
5. **Discarding and K.** Discarding entries count toward K (rule 6) so a peer cannot hold unbounded entries. Is closing at K+1 too harsh when some of the K were refusals the peer was never told about? This couples to item 1.
6. **Rule 17.** A reply cut off mid-flight leaves the peer still sending. Discarding absorbs it, bounded by the request's own entitled size.
7. **The expired list's bounds.** Its length is at most the request table's size. Its time bound is a figure not yet derived.
8. **A full pool marks this node's own sends (`WSZ-4`).** When the pool for messages peers start is full, a peer's opening is refused while replies to this node's own requests still arrive through their own pool. A peer that fills the pool can then see which traffic keeps moving, and that is this node's own. It is the fault the mempool owner removes from its lanes (#1581): a shared figure refuses some sources while this node's own sends continue. The remedy is per-source: each source has its own bound, no shared figure refuses, and this node's own traffic has no priority over a peer's. **RULED 2026-11-28 (Rick): "drop the shared pool"** (`WIRE_SIZE_SYSTEM.md` `WSZ-4`, amended). Rule 7's "the pool is full" reads as the session's own share.

## 7. Types, not bare integers

Levin's caps are bare `u64` values compared with `min`, with `u64::MAX` standing for "no cap" (`rust/shekyl-levin/src/ingress.rs`, `ingress_payload_cap`; `reader.rs`, `limit_for`). That shape is the C++ one carried over. The link layer does not repeat it:

- `Declared`, `Cap` and `Charge` are distinct types. A `Declared` becomes a `Charge` only through admission, which takes the command's `Cap` and the pool.
- No value means "unlimited". Every command has a `Cap`; a chain-state cap is supplied, never defaulted.
- A delivered message owns its `Charge`, and dropping it is the release (rule 118), so a charge cannot be leaked or released twice.

## 8. Not in this draft

The send-side scheduler's speed-up curve, every measured figure (F, pools, share, deadlines, piece size), K's derivation from the protocol's own concurrency (`WSZ-8`, amended 2026-12-05), and the command table's request and reply pairing, which is mechanical.
