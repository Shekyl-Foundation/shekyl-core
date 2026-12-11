# Flexible Transcript

Flexible Transcript is a crate offering:
- `Transcript`, a trait offering functions transcripts should implement.
- `DigestTranscript`, a competent transcript format instantiated against a
  provided hash function.
- `MerlinTranscript`, a wrapper of `merlin` into the trait (available via the
  `merlin` feature).
- `RecommendedTranscript`, a transcript recommended for usage in applications.
  Currently, this is `DigestTranscript<Blake2b512>` (available via the
  `recommended` feature).

The trait was created while working on an IETF draft which defined an incredibly
simple transcript format. Extensions of the protocol would quickly require a
more competent format, yet implementing the one specified was mandatory to meet
the specification. Accordingly, the library implementing the draft defined an
`IetfTranscript`, dropping labels and not allowing successive challenges, yet
thanks to the trait, allowed protocols building on top to provide their own
transcript format as needed.

`DigestTranscript` takes in any hash function implementing `Digest`, offering a
secure transcript format around it. All items are prefixed by a flag, denoting
their type, and their length.

`MerlinTranscript` was used to justify the API, and if any issues existed with
`DigestTranscript`, enable a fallback. It was also meant as a way to be
compatible with existing Rust projects using `merlin`.

This library was
[audited by Cypher Stack in March 2023](https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf),
culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06).
Any subsequent changes have not undergone auditing.

This library is usable under no_std.

## Provenance

- **Origin.** serai's `crypto/transcript` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `flexible-transcript` 0.3.4 (2025-08-20). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `329fdf3a39d36921c94b665764caa152fdf08f0ed631085ba4ee7e51899d93b4`, the checksum the lockfile pinned.
- **Its serai commit.** **Established.** The packaging record names serai `900a6612d79ae6e884b1b2a13926ff3ce3484d9a` at `crypto/transcript`, and that commit holds exactly these sources.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-transcript` as the workspace crate `shekyl-transcript`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/transcript` to this crate. Every commit on serai's `next` from `900a6612d7` to `bcb6d2003e` that touches it is read below ("Upstream commits read"); every later one is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-05:** the Merlin adapter (`merlin.rs`, the `merlin` feature) is deleted: no Shekyl crate
  enabled it, and Shekyl's transcripts are Blake2b (STROBE was rejected, FCMP_MEMBERSHIP_ONLY.md).
  The `tests` feature, which exported the test suite to other crates, is gone too; the suite runs
  under `cfg(test)`. The unused `subtle` and `std-shims` dependencies are dropped (upstream did the
  same for `subtle` in `677a2e5`). `merlin` and `byteorder` leave the lockfiles and the crypto
  closure record.
- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, first-party:** the package is `shekyl-transcript`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints.clippy]`, `[lints.rust]`).


In serai, from the audited commit to `900a6612d7`, newest first (24 commits touching `crypto/transcript`):

| Commit | Date | Subject |
|---|---|---|
| `900a6612` | 2025-08-19 | Use std-shims to reduce flexible-transcript MSRV to 1.66 |
| `cb0deadf` | 2025-08-18 | Version bump flexible-transcript |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `9af111b4` | 2024-06-13 | Rust 1.79, cargo update |
| `2a05cf32` | 2024-06-01 | June 2024 nightly update |
| `065d314e` | 2023-12-17 | Further expand clippy workspace lints |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `6efc313d` | 2023-11-21 | Add/update msrv for common/*, crypto/*, coins/*, and substrate/* |
| `05dc474c` | 2023-10-31 | Correct std feature-flagging |
| `9cdca1d3` | 2023-10-05 | Use the newly stabilized div_ceil |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `53d86e2a` | 2023-08-01 | Latest clippy |
| `5765d1d2` | 2023-05-01 | Update to May's nightly |
| `1e448dec` | 2023-04-22 | Add no_std support to transcript, dalek-ff-group, ed448, ciphersuite, multiexp, schnorr, and monero-generators |
| `47be373e` | 2023-03-28 | Resolve #268 by adding a Zeroize to DigestTranscript which writes a full block |
| `952cf280` | 2023-03-20 | Bump crate versions |
| `8d4d630e` | 2023-03-20 | Fully document crypto/ |
| `df2bb79a` | 2023-03-20 | Clarify further changes have not been audited |
| `ab1e5c37` | 2023-03-16 | Don't use a relative link to link to the audit |
| `0d4b66dc` | 2023-03-16 | Bump package versions |
| `4ed819fc` | 2023-03-16 | Document crypto crates with audit notices |
| `caf37527` | 2023-03-16 | Merge branch 'develop' into crypto-tweaks |
| `375887bb` | 2023-01-11 | Update licenses |

### Upstream commits read

The upstream watch maps serai's `crypto/transcript` to this crate from `900a661`; these are the commits on serai's `next` up to `f483295` that touch that path, each ported here or recorded with its reason.
The watch reads `next`'s first-parent line, so the commits a merge brought onto it are read too, each listed just before its merge.

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `8013c56` | Sets the crate's MSRV to 1.73. | No: upstream's MSRV. This crate takes the workspace's `rust-version`. |
| `677a2e5` | Drops the unused `subtle` dependency. | No: upstream's manifest. |
| `8c36610` | The merge of serai's `develop` into `next`. | Nothing of its own: the commits it brought are read on their own. Its tree at this path is `develop`'s, so the state of `8013c56` gave way to `900a661`'s, which Shekyl holds. |
| `e3e4132` | Updates the licence years. | No: this crate keeps the `LICENSE` its sources were published under. |
| `12cfa6b` | Drops `std-shims` and its prelude import, raising the MSRV to 1.73. | No: upstream's MSRV and manifest. |
| `90bc364` | Moves to digest and blake2 0.11 release candidates, whose `core_api` is `block_api`. | No: dependency versions. Shekyl's transcript is on digest and blake2 0.10. |
| `a141dea` | Removes `SecureDigest`, the bound that a transcript's hash outputs at least 256 bits, and moves to newer release candidates. | No: Shekyl keeps the bound; shekyl-ciphersuite's `Ciphersuite::H` requires it. |
| `87ee879` | `doc_auto_cfg` becomes `doc_cfg`. | No: it applies only under `--cfg docsrs`, which Shekyl's builds and CI do not set. |
| `4d16741` | `as_u8` takes `self` by value, and a semicolon, under Rust 1.92's clippy. | No: upstream's lint policy. This crate is under the workspace lints. |
| `50a705e` | Updates the licence years. | No: as `e3e4132`. |
| `ae625e0` | `cargo update`: the blake2 and sha2 requirements. | No: blake2 and sha2 0.11, which this crate does not use. |
| `7de494d` | Names the copyright holders "Serai Contributors" in `LICENSE`. | No: as `e3e4132`. |
| `2a1937b` | `cargo update`: the sha2 dev-dependency requirement. | No: as `ae625e0`. |
| `da2a51f` | A type annotation in the `Zeroize` implementation's `mark_read`. | No: the same code, for a newer compiler. |
| `846fbb2` | Replaces `Zeroize`, which absorbs two blocks of `0xFF` into the hash, with `ZeroizeOnDrop`. `RecommendedTranscript` becomes a Blake2b-512 of serai's own whose state and buffer are cleared on drop, so the copy that `challenge` finalizes is cleared too. Its output is Blake2b-512's. | No: it is built on digest and blake2 0.11 (blake2's `zeroize` feature and digest's `buffer_ct_variable!`); this crate is on 0.10, whose Blake2b clears nothing on drop. |
| `c0e8f0d` | The merge of serai's `next-polkadot-sdk` into `next`. | Nothing of its own: the commits it brought are read on their own. The two merges of `next` into that branch it carries (`3541197`, `6561375`) have none either. |
| `3a5d4f2` | Names the optional dependencies as features with `dep:`. | No: upstream's manifest. |
| `47e0042` | The README calls the draft an IRTF draft and its transcript `IrtfTranscript`. | No: README wording. |
| `e509c4f` | Denies `missing_docs` and documents `Transcript::Challenge`. | No: documentation, under upstream's lints. |
| `daa2513` | Two `assert!(a != b)` in the tests become `assert_ne!`. | No: the same tests. |
| `bc1bf4f` (#1255) | Edition 2024, and digest and blake2 requirements of 0.11. | No: upstream's packaging. This crate takes the workspace's edition. |
| `f736595` | Removes the `Send` bound from `Transcript` and `DigestTranscript`'s hash, and `Send + Sync` from `Transcript::Challenge`. | No: upstream's API direction. |
