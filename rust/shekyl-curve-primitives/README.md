# Monero Primitives

Primitive structures and functions for the Monero protocol.

This library is usable under no-std when the `std` feature (on by default) is
disabled.

### Cargo Features

- `std` (on by default): Enables `std` (and with it, more efficient internal
  implementations).

## Upstream

- **Origin.** monero-oxide's `monero-oxide/primitives` (`monero-primitives`), with `Commitment` from `monero-oxide/ed25519`. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  upstream's `monero-oxide/primitives` and `monero-oxide/ed25519` (bar the files other crates took) to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `6313959` (#176) | Adds `Blake2bMonero`, Blake2b with a "Monero" personalization. | No: nothing here would use it (see `shekyl-fcmp-proofs` and `shekyl-curve-generators`). |
| `71da8f0` (#182) | The ed25519 crate depends on blake2 for that hash. | No, as above. |
| `d5b2ee7` (#190) | Version bumps. | No: upstream's packaging. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
| `497f60b` | Version bumps after that merge. | No: upstream's packaging. |
