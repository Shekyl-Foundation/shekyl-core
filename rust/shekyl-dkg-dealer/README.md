# Distributed Key Generation - Dealer

This crate implements a dealer key generation protocol for the
[`dkg`](https://docs.rs/dkg) crate's types. This provides a single point of
failure when the key is being generated and is NOT recommended for use outside
of tests.

This crate was originally part of (in some form) the `dkg` crate, which was
[audited by Cypher Stack in March 2023](
  https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf
), culminating in commit [669d2dbffc1dafb82a09d9419ea182667115df06](
  https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06
). Any subsequent changes have not undergone auditing.

## Provenance

- **Origin.** serai's `crypto/dkg/dealer` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `dkg-dealer` 0.6.0 (2025-08-18). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `baf1230af3c12aa00106bbb6483b036dc7793e920802bbf9b4e7af6cf5ec41c0`, the checksum the lockfile pinned.
- **Its serai commit.** **Established.** The packaging record names serai `a42c461e07f73b67da15f3fa8162ff43c2127bf2` at `crypto/dkg/dealer`, and that commit holds exactly these sources. That commit sits on a pull request's branch; serai's `next` holds the same tree at `cc662cb591`, so the list below and the upstream watch run from there.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-dkg-dealer` as the workspace crate `shekyl-dkg-dealer`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/dkg/dealer` to this crate. Every commit on serai's `next` from `cc662cb591` to `37161c1146` that touches it is read below ("Upstream commits read"); every later one is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. The crate did not exist at the audited commit: serai `c642c8c1` (2025-08-18) split it out of `dkg`, so its changes are listed from there. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-05, `key_gen` checks the group before drawing a secret:** it calls `ThresholdParams::new`
  on the threshold and participant count before it draws any coefficient. Upstream checks only inside
  the per-participant loop, which is empty when the participant count is 0, so `key_gen(rng, 1, 0)`
  returned `Ok` with no keys; it now returns `DkgError::ZeroParameter`. It draws exactly `threshold`
  coefficients; upstream's `threshold.max(1)` only mattered for a zero threshold, which is now refused
  first. The crate's tests cover a zero participant count, a zero threshold, a threshold above the
  participant count, and a 2-of-3 group. The crate root denies `unsafe_code`.
- **2026-12-04, first-party:** the package is `shekyl-dkg-dealer`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints.clippy]`, `[lints.rust]`).


In serai, from the audited commit to `cc662cb591`, newest first (2 commits touching `crypto/dkg/dealer`):

| Commit | Date | Subject |
|---|---|---|
| `cc662cb5` | 2025-08-18 | Version bumps, add necessary version specifications |
| `b6edc94b` | 2025-08-18 | Add dealer key generation crate |

### Upstream commits read

The upstream watch maps serai's `crypto/dkg/dealer` to this crate from `cc662cb591`. These are the
commits on serai's `next` up to `37161c1146` that touch it, each ported here or recorded with its
reason. The watch reads `next`'s first-parent line, so the commits a merge brought onto it are read
too, each listed just before its merge.

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `1b37dd2` | Brought by `8c36610`. Sets `rust-version` to 1.79. | No: the crate takes the workspace's `rust-version`. |
| `1e02401` | Brought by `8c36610`. Sets `rust-version` to 1.74. | No: the crate takes the workspace's `rust-version`. |
| `ddbc32d` | Brought by `8c36610`. Sets `rust-version` to 1.73. | No: the crate takes the workspace's `rust-version`. |
| `900a661` | Brought by `8c36610`. Sets `rust-version` to 1.66. | No: the crate takes the workspace's `rust-version`. |
| `8c36610` | The merge of serai's `develop` into `next`. | Nothing of its own: the commits it brought are read on their own. |
| `12cfa6b` | Raises `rust-version` to 1.73. | No: the crate takes the workspace's `rust-version`. |
| `90bc364` | Raises `rust-version` to 1.85. | No: the crate takes the workspace's `rust-version`. |
| `a141dea` | `key_gen`'s `Ciphersuite` bound becomes `GroupIo + Id`. | No: Shekyl keeps its own `Ciphersuite` trait (`shekyl-ciphersuite`). |
| `d6d96fe` | Enables `std-shims`'s `alloc` feature. | No: the locked `std-shims` 0.1.5 has no `alloc` feature and always builds with `alloc`. |
| `87ee879` | `doc_auto_cfg` becomes `doc_cfg`. | No: the attribute applies only under `docsrs`, which nothing in Shekyl's builds sets. |
| `a82ccad` | Brought by `c0e8f0d`. The same change as `d6d96fe`, on `next-polkadot-sdk`. | No: as `d6d96fe`. |
| `4d16741` | Brought by `c0e8f0d`. The map capacities take `usize::from(participants)` in place of an `as` cast. | No: style; widening a `u16` cannot truncate either way. |
| `6d844aa` | Brought by `c0e8f0d`. Trait imports become `as _`. | No: style, under upstream's lints. |
| `50a705e` | Brought by `c0e8f0d`. Licence years to 2021-2026. | No: the crate keeps the `LICENSE` it was published with. |
| `7de494d` | Brought by `c0e8f0d`. The licence's copyright holder becomes Serai Contributors. | No: as `50a705e`. |
| `c0e8f0d` | The merge of serai's `next-polkadot-sdk` into `next`. | Nothing of its own: the commits it brought are read on their own. The two merges of `next` into that branch it carries (`3541197`, `6561375`) have none either. |
| `e509c4f` | Denies `missing_docs`. | No: a lint attribute; the crate is under the workspace's lints. |
| `8dc1e51` | Adds `share`, which deals an existing key as the polynomial's constant term, and builds `key_gen` on it (serai issue 217); drops the `Id` bound. | No: Shekyl's two callers, `shekyl_fcmp::frost_sal::dealer_split` and `shekyl-frost`'s test `key_gen`, each split a freshly sampled key through `key_gen`, and nothing deals an existing key. Shekyl's `key_gen` already refuses a zero threshold or zero participants before drawing a secret (see the change log above). |
| `bc1bf4f` (#1255) | Edition 2024 and version requirements without `^`. | No: packaging; the crate keeps edition 2021. |
| `bcb6d2003e` | Fixes serai issue 1293: `share`, and `key_gen` through it, refuses a group with no participants with `DkgError::ZeroParameter` where it returned `Ok` with no keys. | Already so: Shekyl has no `share` (`8dc1e51` above), and its `key_gen` checks the group's shape before it draws any coefficient, refusing zero participants (the change log above; test `no_participants_is_refused`). |
| `7a351c1` | A test: a 3-of-5 Ristretto split whose keys agree on each other's verification shares and the group key, and round-trip through `serialize` and `read`; dev-dependencies for it. | No: Shekyl's tests cover the split (the crate's own, `shekyl-frost`'s through `key_gen`, and `shekyl_fcmp::frost_sal`'s `dealer_split` ones), and `serialize` is deleted (`shekyl-dkg`, `3566a69`). |
| `3566a69` | The test above reads `serialize`'s `Box<[u8]>` through `as_ref`. | No: the test is not here. |
