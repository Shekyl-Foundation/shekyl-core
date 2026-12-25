# shekyl-levin

The p2p protocol's messages: the closed command set, each command's payload
codec and cap, and the command table the link layer is built over.

## What this crate is

- **The command set and its caps** (`Command`, `PayloadCap`, `CapsInForce`,
  `TipCaps`): which commands exist, and the most bytes a message of each
  may be.
- **The payload codecs**: handshake and timed sync (1001 / 1002),
  `network_address`, the transaction and block notices, the chain-sync and
  bundle commands. They are typed maps over the first-party
  `shekyl-portable-storage`; cryptonote blobs stay opaque bytes
  (`shekyl-wire`).
- **The command table** (`LINK_COMMANDS`): each command's request capacity
  and answer, as `shekyl-link` reads them.

## What this crate is not

- **Not a framing layer.** A message travels in the link layer's cells
  (`shekyl-link`; [`LINK_LAYER_LAYOUT.md`](../../docs/design/LINK_LAYER_LAYOUT.md)).
- **Not the session.** Connection management, deadlines and the matching of
  a reply to its request are `shekyl-p2p-session`'s and `shekyl-link`'s.
