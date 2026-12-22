# Link layer, slice 1: the cell codec, and the layout brought up to the rulings

**Status: OPEN** — issued 2026-12-06 (Rick). The cell codec is built in `rust/shekyl-link` (as of 2026-12-07, #1654) and no session uses it yet. Slice 2, the receive side, is built there too (as of 2026-12-21), on the rulings of that day ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §5 and §6).
**For:** the cover lane (also the relay lane).
**Rulings:** [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md) (`WSZ-0` to `WSZ-8` and their amendments); the §6 walk of [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md), ruled 2026-12-06 and recorded in `WIRE_SIZE_SYSTEM.md` (*The layout's §6 walk*), with the cap census there.
**Read at:** dev `598700aa59`. Re-read every anchor at your base.

## 1. What changed in the design on 2026-12-06

| Item | Ruled |
| --- | --- |
| 2 | The request id is 4 bytes. |
| 3 | The per-session share is a protocol figure: the largest message a peer may start plus room for its one-cell messages (amended 2026-12-21: the sum of the multi-cell caps, plus one one-cell message). A peer past its share is closed. `WSZ-4`'s "refused" becomes "close". |
| 4 | The charge counts wire bytes (`declared`). Decoding's extra memory is a derived multiple per command; it sets node-wide memory, never the share. |
| 6, 7 | A reply that misses its deadline closes the session, started or not. The Discarding state and the expired-id list are deleted. `WSZ-5`'s "stays with the owner" becomes "the session closes". |
| 1, 5, 8 | Item 1 (refusal signal) falls away with item 3; item 5 closes with item 3; item 8 is settled by `WSZ-4`'s amendment of 2026-11-28. |
| Caps | Every cap a message may be sent under is derived from Shekyl's own figures. Eight rows, three lanes. |

## 2. This PR

One PR, defined by its end state. Two parts.

**A. The layout document brought up to the rulings.** `LINK_LAYER_LAYOUT.md` becomes draft 2:
- §4: two states, Absent and Open. Discarding and the expired list are gone.
- §5, in draft 1's numbering: transition 7 closes; transitions 10, 13 and 17 go (a reply to an id not in the request table closes, as transition 11 does; a missed reply deadline closes); transition 16 moves the request to "closed on expiry"; renumber.
- §6: each item marked with its ruling and date.
- §8: K's derivation and the census named as what the receive side waits on.
- `WIRE_SIZE_SYSTEM.md`: the amendments to `WSZ-2`, `WSZ-4` and `WSZ-5`, dated.

**B. The cell codec.** A crate of its own, below the session and above the connector's channel (`WSZ-0`). Name it; say why in the PR.
- The 7-byte cell header (`length` u16 counting itself, `flags` u8, `id` u32) and the 6-byte message header (`command` u16, `declared` u32), encode and decode, as §2 and §3 lay them out.
- **Types, not bare integers (§7):** `CellLength`, `Flags`, `MessageId`, `Command`, `Declared` are distinct types. `Declared`, `Cap` and `Charge` exist as types even though slice 1 only uses `Declared`; admission, which turns one into another, is slice 2.
- **Every refusal in §5 that a cell can show on its own** is a typed decode error with its own cause: length under 7, an unknown flag bit, and `OPEN` without room for the message header. One cause, one variant (Rick, 2026-11-18). A cell over 65,535 bytes cannot be written in the two-byte `length`, so a reader never meets one; a sender is refused it by `CellBuildError::BodyOverCell` (layout §2).
- `DUMMY` decodes; nothing sends one (`CBS-E3` is open).
- F, the floor on a non-final cell's body, is a named constant marked provisional, with the measurement that settles it and a release-checklist line (`WSZ-8` step 3). The codec reports a short non-final cell; the rule that closes on it is slice 2's.
- No session, socket or command-table change. Nothing calls the crate yet.

## 3. Proofs

1. Round trip: every header decodes to what was encoded, over the full range of each field.
2. Each decode refusal has a test, and a red edit that makes it pass wrongly.
3. A fuzz target over arbitrary bytes: decode never panics and never reads past its input.
4. The crate has no `unsafe`, and no dependency the estate rules don't already allow.

## 4. What waits, and owes

- **Slice 2, the receive side,** is built (as of 2026-12-21).
- **K, from the protocol,** was ruled 2026-12-07 (`WSZ-6`): one unfinished peer-started message per command, counted from the command table. It is 4.
- **The block caps** in the census are the cover lane's; write them as functions of the block-size rule, not numbers.
- **The guard reading** for `CBS-E1` is still owed; it reads only the sampler's files.

## 5. Report

Design decisions and problems you cannot solve go to Rick. Nothing else.
