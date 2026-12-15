# Shekyl RPC

Trait for an RPC connection to a Monero daemon, built around shekyl-oxide.

This library is usable under no-std when the `std` feature (on by default) is
disabled.

### Cargo Features

- `std` (on by default): Enables `std` (and with it, more efficient internal
  implementations).

## Upstream

- **Origin.** monero-oxide's daemon RPC, now upstream's `monero-oxide/interface` (it was `rpc` when Shekyl took it). Shekyl's client has been rewritten since: the wallet's daemon methods, faults and refusals are Shekyl's. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  upstream's `monero-oxide/interface` (bar the transport) to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `946ec5f` (#178) | Block-fetch batching fixes in the daemon interface, and fee-rate checks. | Not applicable: upstream's block fetching and fee-rate interface are not in this client. |
| `d5b2ee7` (#190) | Another batching fix, and documentation of the decoy interface. | Not applicable, as above (Shekyl has no decoys). |
| `5dd2013` (#189) | Readies the crates for publishing. | No: upstream's packaging. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
| `46135ae` | Version bumps. | No: upstream's packaging. |
