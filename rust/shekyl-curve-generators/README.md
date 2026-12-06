# Monero Generators

Generators used by Monero in both its Pedersen commitments and Bulletproofs(+).
An implementation of Monero's `hash_to_ec` is included, as needed to generate
the generators.

This library is usable under no-std when the `std` feature (on by default) is
disabled.

### Cargo Features

- `std` (on by default): Enables `std` (and with it, more efficient internal
  implementations).

## Upstream

- **Origin.** monero-oxide's generator crates, `monero-oxide/ringct/fcmp++/generators` and `monero-oxide/ringct/bulletproofs/generators`, with the hash to point from `monero-oxide/ed25519/src/point.rs`. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  those three paths and upstream's `monero-oxide/ed25519/tests` (its hash-to-point vectors) to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `6313959` (#176) | Version bumps of the generator crates. | No: upstream's packaging. |
| `71da8f0` (#182) | The unbiased hash to point hashes through Blake2b with a "Monero" personalization, so T, U and V move; its vectors are rewritten to Monero core's. | No. This crate's generators come from its own hash to point and are frozen at genesis (`src/tests/frozen_points.rs`, Q6). Each is hash-derived either way, with no known discrete logarithm; Shekyl has no Monero chain to match. |
| `d5b2ee7` (#190) | Version bumps. | No: upstream's packaging. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
| `497f60b` | Version bumps after that merge. | No: upstream's packaging. |
| `664712d` (#187) | U and V become constants of their compressed bytes, with tests reproducing them from the hash. | No: `frozen_points` already pins U's and V's bytes against their derivation here. Upstream's bytes are its post-`71da8f0` values. |
| `46135ae` | Version bumps. | No: upstream's packaging. |
