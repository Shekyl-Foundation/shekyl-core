# Monero Bulletproofs(+)

Bulletproofs(+) range proofs, as defined by the Monero protocol.

This library is usable under no-std when the `std` feature (on by default) is
disabled.

### Cargo Features

- `std` (on by default): Enables `std` (and with it, more efficient internal
  implementations).
- `compile-time-generators` (on by default): Derives the generators at
  compile-time so they don't need to be derived at runtime. This is recommended
  if program size doesn't need to be kept minimal.

## Upstream

- **Origin.** monero-oxide's `monero-oxide/ringct/bulletproofs` (`monero-bulletproofs`), Bulletproofs+ only. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  upstream's `monero-oxide/ringct/bulletproofs` (bar its `generators`) to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `6313959` (#176) | Drops a TODO comment from the transcript; version bumps. | No: nothing to take. |
| `946ec5f` (#178) | `zip(R)` for `zip(R.into_iter())` in the weighted inner product; the rest is in the original Bulletproofs. | No: a style change with no effect, under upstream's lints. The original Bulletproofs are not here. |
| `d5b2ee7` (#190) | The original Bulletproofs' inner product; version bumps. | No: the original Bulletproofs are not here. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
