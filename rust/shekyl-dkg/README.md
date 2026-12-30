# Distributed Key Generation

A crate implementing a type for keys, presumably the result of a distributed
key generation protocol, and utilities from there.

This crate used to host implementations of distributed key generation protocols
as well (hence the name). Those have been smashed into their own crates, such
as [`dkg-musig`](https://docs.rs/dkg-musig) and
[`dkg-pedpop`](https://docs.rs/dkg-pedpop).

Before being smashed, this crate was [audited by Cypher Stack in March 2023](
  https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf
), culminating in commit [669d2dbffc1dafb82a09d9419ea182667115df06](
  https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06
). Any subsequent changes have not undergone auditing.

## Provenance

- **Origin.** serai's `crypto/dkg` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `dkg` 0.6.1 (2025-08-18). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `881ac13c8de9ec314164a624980704110bbba50f7f5027b4dc839ad9e060f001`, the checksum the lockfile pinned.
- **Its serai commit.** **Established.** The packaging record (`.cargo_vcs_info.json`) names serai `8424516cbf71149cb6e14a65da7f5c09c6736846` at `crypto/dkg`, and that commit holds exactly these sources. That commit sits on a pull request's branch; serai's `next` holds the same tree at `104c0d4492`, so the list below and the upstream watch run from there.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-dkg` as the workspace crate `shekyl-dkg`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/dkg` to this crate. Every commit on serai's `next` from `104c0d4492` to `37161c1146` that touches it is read below ("Upstream commits read"); every later one is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-29:** the Lagrange group key is the constant term of the one polynomial
  `lagrange_group_key` reconstructs, so `ThresholdKeys::new` does not interpolate that polynomial
  a second time. A share set that is not that polynomial is
  `DkgError::VerificationSharesOffPolynomial`; a method of interpolation that does not apply stays
  `InapplicableInterpolation`. `Debug` for `ThresholdKeys` and `ThresholdView` prints the group key
  and the verification shares, and omits the scalar and the offset. The stored verification shares
  are a `SharesByParticipant`, indexed by participant, which wipes each point: `HashMap` does not
  implement `Zeroize`, and `ThresholdCore` and `ThresholdView` derive it, so a field that cannot be
  wiped does not build. `ThresholdView` derives `ZeroizeOnDrop` for the same reason. One test holds
  the redaction.
- **2026-12-29, from upstream:** three changes ported from serai's `next`, each in the table
  below. `ThresholdKeys` wipes its scalar and offset on drop, and `ThresholdView` wipes on drop
  (`7a351c1`): an offset can be secret, as the SAL's `y_kem - o_blind` is, and it outlived the
  keys. `ThresholdKeys::new` refuses a secret share that is not the discrete logarithm of its
  holder's verification share (`DkgError::IncorrectSecretShare`), and, under Lagrange
  interpolation, verification shares that do not lie on one polynomial of degree `t - 1`
  (`dc4b35a`, the check `d826b5a` wrote for `dkg-recovery`); its one shipped caller,
  `shekyl_fcmp::frost_sal::threshold_keys`, already made both checks, so the type now holds them
  for any later caller. `serialize` is deleted (`3566a69`): it wrote the secret share into a
  growing `Zeroizing<Vec<u8>>`, whose reallocations leave unwiped copies, and nothing called it.
  `write` and `read`, and the bytes they use, are unchanged. Three tests hold the changes.
- **2026-12-05, from upstream:** two fixes ported from serai's `next`, each in the table below.
  `ThresholdKeys::new` refuses a constant interpolation whose factors are not one per participant
  (`b8c7295`, serai issue 685), where a short list panicked on its index once the group key was
  interpolated; the crate's first test holds it. `ThresholdCore` and `ThresholdView` wipe on
  `Zeroize`, including `ThresholdView`'s `interpolation` (`846fbb2`).
- **2026-12-05:** the `borsh` feature is deleted: no Shekyl crate enabled it, and Shekyl writes
  and reads keys through `ThresholdKeys::write` and `read`. `borsh`, `borsh-derive`, `bytes` and
  `cfg_aliases` leave the crypto closure record, which held them for this encoding only.
- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, first-party:** the package is `shekyl-dkg`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints.clippy]`, `[lints.rust]`).


In serai, from the audited commit to `104c0d4492`, newest first (46 commits touching `crypto/dkg`):

| Commit | Date | Subject |
|---|---|---|
| `104c0d44` | 2025-08-18 | Rename `ThresholdKeys::secret_share` to `ThresholdKeys::original_secret_share` |
| `7c8f13ab` | 2025-08-18 | Raise flexible-transcript requirement as required |
| `cc662cb5` | 2025-08-18 | Version bumps, add necessary version specifications |
| `b6edc94b` | 2025-08-18 | Add dealer key generation crate |
| `cfce2b26` | 2025-08-18 | Update READMEs, targeting an 80-character line limit |
| `9f84adf8` | 2025-08-18 | Smash dkg into dkg, dkg-\[recovery, promote, musig, pedpop\] |
| `38dd8cb1` | 2025-08-18 | Support taking arbitrary linear combinations of signing keys, not just additive offsets |
| `f2563d39` | 2025-08-18 | Correct crypto MSRVs |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `b33a6487` | 2024-07-18 | Rename DKG specified in FROST from FROST to PedPoP |
| `9af111b4` | 2024-06-13 | Rust 1.79, cargo update |
| `a41329c0` | 2024-04-23 | Update clippy now that redundant imports has been reverted |
| `21262d41` | 2024-01-22 | Resolve latest clippy and a couple no longer needed fmt notes |
| `c2fffb98` | 2023-12-17 | Correct a couple years of accumulated typos |
| `065d314e` | 2023-12-17 | Further expand clippy workspace lints |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `11fdb6da` | 2023-12-10 | Coordinator Cleanup (#481) |
| `b296be85` | 2023-11-25 | Replace bincode with borsh (#452) |
| `797604ad` | 2023-11-19 | Replace usage of `io::Error::new(io::ErrorKind::Other, ` with `io::Error::other` |
| `0c341e35` | 2023-11-13 | Fix no-std builds |
| `9f0790fb` | 2023-11-13 | Remove RecommendedTranscript from DKG MuSig |
| `54f19290` | 2023-11-12 | Route blame between Processor and Coordinator (#427) |
| `05dc474c` | 2023-10-31 | Correct std feature-flagging |
| `dd523b22` | 2023-08-08 | Correct transcript minimum version requirements |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `c9bb2845` | 2023-07-13 | Fix the known instance of #295 |
| `93b1656f` | 2023-07-08 | Meaningful changes from aggressive-clippy |
| `47f8766d` | 2023-05-13 | Use proper messages for ValidatorSets/InInstructions pallet |
| `663b5f4b` | 2023-05-13 | Add a context to MuSig key aggregation |
| `227176e4` | 2023-05-13 | Correct various no_std definitions |
| `84c2d730` | 2023-05-12 | Do the minimal amount of work for dkg to compile under no-std |
| `4d50b689` | 2023-05-11 | Add a dedicated function to get a MuSig key |
| `89974c52` | 2023-05-10 | Correct 2/3rds definitions throughout the codebase |
| `ffea02df` | 2023-05-10 | Implement MuSig key aggregation into DKG |
| `5765d1d2` | 2023-05-01 | Update to May's nightly |
| `09d96822` | 2023-04-24 | Document a pair of panics requiring 256 GB of RAM/4 GB of a context |
| `79aff5d4` | 2023-03-28 | ff 0.13 (#269) |
| `952cf280` | 2023-03-20 | Bump crate versions |
| `8d4d630e` | 2023-03-20 | Fully document crypto/ |
| `df2bb79a` | 2023-03-20 | Clarify further changes have not been audited |
| `ab1e5c37` | 2023-03-16 | Don't use a relative link to link to the audit |
| `0d4b66dc` | 2023-03-16 | Bump package versions |
| `4ed819fc` | 2023-03-16 | Document crypto crates with audit notices |
| `caf37527` | 2023-03-16 | Merge branch 'develop' into crypto-tweaks |
| `375887bb` | 2023-01-11 | Update licenses |

### Upstream commits read

The upstream watch maps serai's `crypto/dkg` (bar `dealer`, `recovery`, `evrf` and `musig`) to this
crate from `104c0d4492`. These are the commits on serai's `next` up to `37161c1146` that touch it,
each ported here or recorded with its reason. The watch reads `next`'s first-parent line, so the
commits a merge brought onto it are read too, each listed just before its merge.

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `e4e4245` (#589) | Adds the eVRF DKG under `src/evrf`, reworks the encryption, MuSig and PedPoP modules, and gives the key types an `Interpolation` (constant factors or Lagrange). | Already here for the key types: the reviewed tree holds `Interpolation`. The rest is in crates Shekyl does not take. |
| `251a6e9` (#617) | Constant-time divisors in the eVRF proof; the eVRF feature drops `subtle`. | No: the eVRF DKG is not here. |
| `8013c56` | Raises `rust-version` to 1.80. | No: the crate takes the workspace's `rust-version`. |
| `1889797` | Moves to `thiserror` 2, so `DkgError` derives `Error` without `std`; raises `rust-version` to 1.81. | Already here: the crate uses `thiserror` 2 and derives `Error` unconditionally. |
| `bcd3f14` | One line in the eVRF DKG. | No: the eVRF DKG is not here. |
| `2bc880e` | eVRF proof changes, a pinned `pasta_curves` dev-dependency and a key-promotion test. | No: the eVRF DKG and key promotion are not here. |
| `ca85f9b` | Brought by `8c36610`. Drops `reduce_512` from a key-promotion test. | No: key promotion is not here. |
| `1b37dd2` | Brought by `8c36610`. Sets `rust-version` to 1.79. | No: the crate takes the workspace's `rust-version`. |
| `1e02401` | Brought by `8c36610`. Sets `rust-version` to 1.74. | No: the crate takes the workspace's `rust-version`. |
| `ddbc32d` | Brought by `8c36610`. Sets `rust-version` to 1.73 and imports the `std_shims` prelude. | No: the crate takes the workspace's `rust-version` and builds without the import. |
| `900a661` | Brought by `8c36610`. Sets `rust-version` to 1.66. | No: the crate takes the workspace's `rust-version`. |
| `b63ef32` | Brought by `8c36610`. Drops the crate's Ristretto dev-dependency; the PedPoP and key-promotion tests take Ristretto from dalek-ff-group. | No: the crate's tests use Shekyl's own Ed25519, and PedPoP and key promotion are not here. |
| `8c36610` | The merge of serai's `develop` into `next`. | Nothing of its own: the commits it brought are read on their own. The rest of `develop`'s side is the crate split the reviewed tree already holds. |
| `33faa53` | Removes the `dkg-promote` and `dkg-pedpop` crates under this path. | No: neither crate is here. |
| `738babf` | Adds `Participant::iter`. | No: an addition nothing in Shekyl calls; the crate's own `1..=n` ranges are bounded by the `u16` count. |
| `12cfa6b` | Raises `rust-version` to 1.73. | No: the crate takes the workspace's `rust-version`. |
| `90bc364` | Raises `rust-version` to 1.85. | No: the crate takes the workspace's `rust-version`. |
| `a141dea` | Splits the `Ciphersuite` bound into `GroupIo + Id`. | No: Shekyl keeps its own `Ciphersuite` trait (`shekyl-ciphersuite`). |
| `d6d96fe` | Enables `std-shims`'s `alloc` feature. | No: the locked `std-shims` 0.1.5 has no `alloc` feature and always builds with `alloc`. |
| `87ee879` | `doc_auto_cfg` becomes `doc_cfg`. | No: the attribute applies only under `docsrs`, which nothing in Shekyl's builds sets. |
| `ca93c82` | Removes the optional `borsh` encoding of `Participant` and `ThresholdParams`. | No: nothing in Shekyl enables the `borsh` feature. |
| `a82ccad` | Brought by `c0e8f0d`. The same change as `d6d96fe`, on `next-polkadot-sdk`. | No: as `d6d96fe`. |
| `08f6af8` | Brought by `c0e8f0d`. The same change as `ca93c82`, on `next-polkadot-sdk`. | No: as `ca93c82`. |
| `4d16741` | Brought by `c0e8f0d`. Rust 1.92 lints: `#![no_std]` unconditionally, one `std_shims` import, an `allow` dropped, and two semicolons. | No: upstream's lints; the crate is under the workspace's lints. |
| `6d844aa` | Brought by `c0e8f0d`. Trait imports become `as _`. | No: style, under upstream's lints. |
| `50a705e` | Brought by `c0e8f0d`. Licence years to 2021-2026. | No: the crate keeps the `LICENSE` it was published with. |
| `7de494d` | Brought by `c0e8f0d`. The licence's copyright holder becomes Serai Contributors. | No: as `50a705e`. |
| `846fbb2` | Brought by `c0e8f0d`. The `Zeroize` impls of `ThresholdCore` and `ThresholdView` destructure `Self`, so a new field must be named, and `ThresholdView`'s now wipes its `interpolation`, which it skipped. | Yes. `SharesByParticipant` wipes each point, and `ThresholdCore` and `ThresholdView` derive `Zeroize`, so a field that cannot be wiped does not build. `ThresholdView` still wipes its `interpolation`. |
| `c0e8f0d` | The merge of serai's `next-polkadot-sdk` into `next`. | Nothing of its own: the commits it brought are read on their own. The two merges of `next` into that branch it carries (`3541197`, `6561375`) have none either. |
| `281ded5` | The README names the `musig` and `pedpop` crates by their new names. | No: docs naming crates Shekyl does not take. |
| `b8c7295` | `ThresholdKeys::new` refuses an `Interpolation::Constant` whose factor count is not the participant count (serai issue 685), and `interpolation_factor` documents its panics. | Yes: ported (the factor-count check); a `Constant` with the wrong count would index out of bounds in `interpolation_factor` and panic. |
| `e509c4f` | Denies `missing_docs`, and `ThresholdKeys::read` takes `impl io::Read`. | No: a lint attribute, and the signature of `read` is upstream's API. |
| `99a7210` | Drops the `Id` bound, and with it the ciphersuite ID that `write` prefixes and `read` checks; `read` documents that it checks syntax only. | No: Shekyl keeps its `Ciphersuite` trait and the ID prefix, which makes `read` refuse keys written for another curve. |
| `bc1bf4f` (#1255) | Edition 2024, version requirements without `^`, and a reflowed `Participant::new`. | No: packaging and formatting; the crate keeps edition 2021 and shekyl-core's rustfmt style. |
| `7a351c1` | Wipes on drop in place of `Zeroize`: `ThresholdCore`, `ThresholdKeys` (its scalar and offset) and `ThresholdView` implement `Drop` and `ZeroizeOnDrop`, and `Participant`, `ThresholdParams` and `Interpolation` lose their `Zeroize` derives (serai issue 1290: zeroes need not be a valid value). Also: `DkgError` implements `Display` by hand and drops `thiserror`; `Interpolation::Constant` holds a `Box<[F]>`; `Participant::to_bytes` is hidden; `write` writes the participant through `u16`; documentation and a test of `Participant::iter`. | In part. Ported: `ThresholdKeys` derives `ZeroizeOnDrop`, wiping its scalar and offset, and `ThresholdView` derives `ZeroizeOnDrop` because its share maps wipe. Its offset carries the SAL's `y_kem - o_blind` (`shekyl_fcmp::frost_sal`), and before this neither wiped it at drop; `ThresholdCore` already wiped on drop inside its `Zeroizing`. `Debug` omits the scalar and the offset. Not taken: the derives' removal, since nothing in Shekyl zeroizes those types outside a drop; the rest is upstream's API and dependencies, with the same bytes written. |
| `d826b5a` | In this crate, renames a loop variable in the Lagrange factor. The commit's change is in `dkg-recovery` (see that crate's README). | No: a name. |
| `dc4b35a` | `ThresholdKeys::new` refuses a secret share that is not the discrete logarithm of its own verification share, and, under Lagrange interpolation, reconstructs the polynomial from the first `t` verification shares and refuses any share off it; its group key is that polynomial's constant term, and under constant interpolation a `multiexp` over every share. `write` omits the holder's own verification share and `read` recomputes it. Adds `multiexp` as a dependency. | In part. Ported: the secret-share check (`DkgError::IncorrectSecretShare`) and the polynomial's reconstruction (`lagrange_group_key`). The Lagrange group key is that reconstruction's constant term, so it is not interpolated a second time. A share set off the polynomial is `DkgError::VerificationSharesOffPolynomial`. Not taken: the format change, as no Shekyl program stores these keys' bytes (a member file stores the share and the verification shares, `shekyl-multisig`) and `shekyl-frost`'s test vectors write the format as it is; and constant interpolation's `multiexp`, whose weighted sum is the same key, so `multiexp` does not become a dependency. |
| `3566a69` | `serialize` returns a `Zeroizing<Box<[u8]>>` sized before it is written, because a growing `Zeroizing<Vec<u8>>` cannot wipe the buffers it leaves at a reallocation; `write` takes its writer by value; `std-shims` gains `Write` for `&mut [u8]`. | In part: `serialize` is deleted rather than resized. Nothing in Shekyl called it, and `write` serves any caller that needs the bytes, into a buffer it owns. The rest is upstream's API. |
