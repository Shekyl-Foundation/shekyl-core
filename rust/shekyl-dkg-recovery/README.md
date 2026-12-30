# Distributed Key Generation - Recovery

A utility function to recover a key from its secret shares.

Keys likely SHOULD NOT ever be recovered, making this primarily intended for
testing purposes. Instead, the shares of the key should be used to produce
shares for the desired action, allowing using the key while never
reconstructing it.

Before being smashed, this crate was [audited by Cypher Stack in March 2023](
  https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf
), culminating in commit [669d2dbffc1dafb82a09d9419ea182667115df06](
  https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06
). Any subsequent changes have not undergone auditing.

## Provenance

- **Origin.** serai's `crypto/dkg/recovery` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `dkg-recovery` 0.6.0 (2025-08-18). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `19fd7ef12f5a35aa2fd29310211d51a72d41ee7fc529d66ef16c9262f65ccdf0`, the checksum the lockfile pinned.
- **Its serai commit.** **Established.** The packaging record names serai `a42c461e07f73b67da15f3fa8162ff43c2127bf2` at `crypto/dkg/recovery`, and that commit holds exactly these sources. That commit sits on a pull request's branch; serai's `next` holds the same tree at `cc662cb591`, so the list below and the upstream watch run from there.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-dkg-recovery` as the workspace crate `shekyl-dkg-recovery`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/dkg/recovery` to this crate. Every commit on serai's `next` from `cc662cb591` to `37161c1146` that touches it is read below ("Upstream commits read"); every later one is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. The crate did not exist at the audited commit: serai `6e7a0f9d` (2025-08-18) split it out of `dkg`, so its changes are listed from there. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, first-party:** the package is `shekyl-dkg-recovery`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints.clippy]`, `[lints.rust]`).


In serai, from the audited commit to `cc662cb591`, newest first (4 commits touching `crypto/dkg/recovery`):

| Commit | Date | Subject |
|---|---|---|
| `cc662cb5` | 2025-08-18 | Version bumps, add necessary version specifications |
| `b6edc94b` | 2025-08-18 | Add dealer key generation crate |
| `cfce2b26` | 2025-08-18 | Update READMEs, targeting an 80-character line limit |
| `9f84adf8` | 2025-08-18 | Smash dkg into dkg, dkg-\[recovery, promote, musig, pedpop\] |

### Upstream commits read

The upstream watch maps serai's `crypto/dkg/recovery` to this crate from `cc662cb591`. These are
the commits on serai's `next` up to `37161c1146` that touch it, each ported here or recorded with
its reason. The watch reads `next`'s first-parent line, so the commits a merge brought onto it are
read too, each listed just before its merge.

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `1e02401` | Brought by `8c36610`. Sets `rust-version` to 1.74. | No: the crate takes the workspace's `rust-version`. |
| `ddbc32d` | Brought by `8c36610`. Sets `rust-version` to 1.73. | No: the crate takes the workspace's `rust-version`. |
| `900a661` | Brought by `8c36610`. Sets `rust-version` to 1.66. | No: the crate takes the workspace's `rust-version`. |
| `8c36610` | The merge of serai's `develop` into `next`. | Nothing of its own: the commits it brought are read on their own. |
| `12cfa6b` | Raises `rust-version` to 1.73. | No: the crate takes the workspace's `rust-version`. |
| `90bc364` | Raises `rust-version` to 1.85. | No: the crate takes the workspace's `rust-version`. |
| `a141dea` | `recover_key`'s `Ciphersuite` bound becomes `GroupIo + Id`. | No: Shekyl keeps its own `Ciphersuite` trait (`shekyl-ciphersuite`). |
| `87ee879` | `doc_auto_cfg` becomes `doc_cfg`. | No: the attribute applies only under `docsrs`, which nothing in Shekyl's builds sets. |
| `6d844aa` | Brought by `c0e8f0d`. Trait imports become `as _`. | No: style, under upstream's lints. |
| `50a705e` | Brought by `c0e8f0d`. Licence years to 2021-2026. | No: the crate keeps the `LICENSE` it was published with. |
| `7de494d` | Brought by `c0e8f0d`. The licence's copyright holder becomes Serai Contributors. | No: as `50a705e`. |
| `c0e8f0d` | The merge of serai's `next-polkadot-sdk` into `next`. | Nothing of its own: the commits it brought are read on their own. The two merges of `next` into that branch it carries (`3541197`, `6561375`) have none either. |
| `c9e693d` | Adds `recover_singular_key`, which recovers the key from subsets of the given keys and refuses if any result differs, for tests. `recover_key`'s body is unchanged; its doc now says it assumes no two keys share a participant index. | No: a test utility nothing in Shekyl calls. Shekyl's `recover_key` already refuses two keys with one participant index, through `view`. |
| `1ae4797` | Inside `recover_singular_key`: removing several keys accounts for the indices already removed, and more surplus keys than a `u16` counts is an error where it stopped silently. | No: the fix is inside `recover_singular_key`, which is not here. |
| `e509c4f` | Denies `missing_docs` and documents `NotEnoughKeysProvided`'s fields. | No: docs and a lint attribute; the crate is under the workspace's lints. |
| `99a7210` | `recover_key`'s bound drops `Id`. | No: Shekyl keeps its own `Ciphersuite` trait. |
| `bc1bf4f` (#1255) | Edition 2024 and version requirements without `^`. | No: packaging; the crate keeps edition 2021. |
| `7a351c1` | `RecoveryError` drops its `PartialEq` and `Eq` derives, as `DkgError` loses them upstream. | No: Shekyl's `DkgError` keeps them. |
| `d826b5a` | `recover_key` reconstructs the secret-sharing polynomial and refuses keys whose verification shares do not lie on it, or whose secret shares do not give its constant term; `recover_singular_key`, the factorial search, is removed; `NotEnoughKeysProvided` goes. | No: only `shekyl-frost`'s `tests` feature reaches this crate, and only dev-dependencies enable that feature, so no shipped program recovers a key. `recover_singular_key` is not here. The consistency check reaches Shekyl through `shekyl-dkg` (`dc4b35a`): every key `recover_key` is given has passed it in `ThresholdKeys::new`. Revisit if a shipped program recovers a key. |
| `dc4b35a` | Moves the consistency checks `d826b5a` added here into `dkg`'s `ThresholdKeys::new`, leaving `recover_key` to sum the shares and check the group key. | Already here, in `shekyl-dkg` (its README). |
