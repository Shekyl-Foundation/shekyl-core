# Shekyl FCMP++

Implementation of
[the FCMP++ protocol composition](https://github.com/kayabaNerve/fcmp-plus-plus-paper)
for Shekyl. FCMP++ replaces per-input ring signatures (CLSAG) with a single
proof that spent outputs exist in the full UTXO set curve tree; the proof is
zero-knowledge over that whole set. (Shekyl's transaction composition
identified the spent output anyway through the proof's public 4th-scalar
input until `PL-D3`, 2026-09-14, made the 4th scalar a hiding commitment
opened in-circuit — `PL-D1`, `docs/design/FCMP_SPEND_LINKABILITY.md`.)

This crate is the only proof system accepted by Shekyl consensus from
genesis (HF1). It is a first-party crate (relocated out of the vendored
`shekyl-oxide` tree in the un-vendor) and is wrapped by `shekyl-fcmp`.

This library is usable under no-std when the `std` feature (on by default) is
disabled. `#![deny(unsafe_code)]` is enforced.

### Cargo Features

- `std` (on by default): Enables `std` (and with it, more efficient internal
  implementations).
- `compile-time-generators`: Pre-computes curve generators at build time.
- `multisig`: Enables FROST-based threshold signing for FCMP++ proofs.

## Upstream

- **Origin.** monero-oxide's `monero-oxide/ringct/fcmp++` (`monero-fcmp-plus-plus`): the FCMP++ proof, its spend-authorization and linkability proof (the SAL) and its tests. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  upstream's `monero-oxide/ringct/fcmp++` (bar its `generators`) to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `6313959` (#176) | The SAL challenge and the input transcript hash through Blake2b with a "Monero" personalization. | No. Shekyl's SAL challenge starts with its own domain separator, `SAL_FULL_DST` (`docs/design/FCMP_MEMBERSHIP_ONLY.md` §4.2), frozen at genesis (Q6); the personalization is Monero's own consensus choice. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
| `497f60b` | Import tidying in the SAL's multisig files after that merge. | No: imports only, and this crate's are its own. |
| `cc4812f` | The SAL's multisig state zeroizes on drop. | Yes, for `src/sal/multisig.rs`: shekyl-core `13a1b6d907` (2026-11-28). Upstream's `legacy_multisig.rs` has no counterpart here. |
| `46135ae` | Its part here: the tests unwrap the blind constructors, which became fallible; version bumps. | Already here: the constructors became fallible with fork PR #13's `UnusableDivisor`, and the tests unwrap them. Version bumps are upstream's packaging. |
| `63e7e7d` | Raises the crate's recursion limit to 256. | No: this crate compiles at the default limit with every feature and target. |
