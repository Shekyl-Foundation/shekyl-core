# Cap derivation: brief for three lanes (2026-12-06)

**Status: OPEN** — issued 2026-12-06 (Rick); K's amendment added 2026-12-07. No cap is derived yet.
**For:** the CEN-I4 lane, the archival lane and the cover lane, each for its own rows of the census.
**Ruled by Rick, 2026-12-06:** the share becomes a protocol figure (`WSZ-4` amended; [`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §6 item 3), and the size caps "inherited from Monero with no basis in Shekyl at all" are derived. "Agree with all" to the census and its owners ([`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md), the §6 walk).
**Read at:** dev `598700aa59`; anchors re-checked at `2a535ef02c` (2026-12-07). Re-read every anchor at your base.

## Why

The link layer's per-session share is the largest message a peer may start, plus room for its one-cell messages (amended 2026-12-21: the sum of the multi-cell caps, plus one one-cell message; `WSZ-4`), and it is the same on every node. It cannot be set while the largest caps are Monero's packet limit (100 MB) and inherited envelopes. Each cap below is replaced by a figure derived from Shekyl's own structure, with a const assertion tying it to that derivation, as `CAP_NEW_TRANSACTIONS`, `CAP_REQUEST_HEADERS` and `CAP_REQUEST_BODIES` already have.

## The census

| What | Today | Origin | Lane |
| --- | --- | --- | --- |
| Transaction size, CEN-H1 (consensus) | 1,000,000 B | Monero `CRYPTONOTE_MAX_TX_SIZE`; a test pins it to the old C++ header (`rust/shekyl-chain-rules/src/rules/tx.rs:200`, `rust/shekyl-wire/src/transaction.rs:198`) | CEN-I4 |
| Transaction notice | 1,000,044 B | follows CEN-H1 (`rust/shekyl-levin/src/payload/notifies.rs:185`) | follows |
| Bundle notice | 100 MB | Monero packet limit (`rust/shekyl-levin/src/payload/bundles.rs:54`) | archival |
| Bundle bodies reply | 100 MB | Monero packet limit (`bundles.rs:60`) | archival |
| Compact block notice | 4 MiB | inherited envelope (`rust/shekyl-levin/src/ingress.rs:126`) | cover |
| Missing-transactions request | 1 MiB | inherited envelope (`ingress.rs:132`) | cover |
| Pool refill request | 4 MiB | inherited envelope (`ingress.rs:136`) | cover |
| Block bodies reply | 100 MB | Monero packet limit (`rust/shekyl-levin/src/payload/sync.rs:110`) | cover |

## Each lane

- **CEN-I4: the transaction size (consensus, frozen at genesis).** Derive the largest legal transaction's serialized size from the shapes the lane already derived: the input cap, the output cap, the PQ authorisations, the proofs, the extra field's cap. CEN-H1 becomes that figure. The test that pins it to the C++ header goes. A Round 0 entry in the input-cap record ([`CEN_I4_INPUT_CAP_DERIVATION.md`](CEN_I4_INPUT_CAP_DERIVATION.md)), ruled by Rick, since it is consensus.
- **Archival: the bundle notice and the bundle bodies reply.** Derive each from the bundle's own structure and its largest legal content per block.
- **Cover: the compact block notice, the missing-transactions request, the pool refill request and the block bodies reply.**
  - The block caps from the block size rules. Where a cap depends on chain state, it is supplied by the session layer at the current tip, as the layout's transition 5 already provides.
  - **Write each block cap as a function of the block-size rule, not as a number.** The zone and the design load are still to be derived by the economics sim (EUP-5 G; Rick expects about 90 spends a block, against 30 today). A cap written against today's figure would be wrong when the sim moves it; a cap written against the rule follows it.
  - The refill request from the pool's own bounds; the refill reply is one batch per request ([`POOL_OWNER_ROUND.md`](POOL_OWNER_ROUND.md) §5d).
  - Replies are bounded by what was asked (`WSZ-2`), so derive them from the request's count times the largest item.

## What these caps also set: K (`WSZ-6` amended, 2026-12-07)

K is one unfinished peer-started message per command, per session, per direction, and its value is the number of peer-started commands whose cap exceeds one cell body (65,528 B), computed at compile time from the command table. It is 6 today. A derivation that brings a peer-started cap to 65,528 B or below drops that command out of K on its own; the missing-transactions request is the likely one. Report any cap that crosses that line in either direction.

## What waits

- The cell codec (`WSZ-8` step 3, slice 1) does not wait.
- The receive side and the share wait for all eight rows.

## Report

Each derivation with its inputs, the const assertion, and any figure that came out larger than expected. Design decisions and problems you cannot solve go to Rick; nothing else.
