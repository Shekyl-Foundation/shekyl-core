# Monero IO

Serialization functions, as within the Monero protocol.

This library is usable under no-std when the `std` feature (on by default) is
disabled.

### Cargo Features

- `std` (on by default): Enables `std` (and with it, more efficient internal
  implementations).

## Upstream

- **Origin.** monero-oxide's `monero-oxide/io` (`monero-io`), with point compression from `monero-oxide/ed25519/src/compressed_point.rs`. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  those two paths and upstream's `monero-oxide/ed25519/tests` (its decompression vectors) to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `71da8f0` (#182) | Its tests move into one known-answer file, with vectors for Monero core's hash to point. | No: Monero's vectors, for a hash to point Shekyl does not use (see `shekyl-curve-generators`). |
| `a941dff` (#164) | `varint_len(0)` returns 1, not 0. | Not needed: this crate's `varint_len` subtracts before dividing and returns 1 for zero. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
| `4eff9f7` (#188) | The constant `T` takes the value `71da8f0`'s hash gives. | No. Shekyl's T is in `shekyl-curve-generators`, derived by its own hash to point and frozen at genesis (`61b736…`). |
