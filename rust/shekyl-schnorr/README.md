# Schnorr Signatures

A challenge (and therefore HRAm) agnostic Schnorr signature library. This is
intended to be used as a primitive by a variety of crates relying on Schnorr
signatures, voiding the need to constantly define a Schnorr signature struct
with associated functions.

This library provides signatures of the `R, s` form. Batch verification is
supported via the multiexp crate. Half-aggregation, as defined in
<https://eprint.iacr.org/2021/350>, is also supported.

This library was
[audited by Cypher Stack in March 2023](https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf),
culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06).
Any subsequent changes have not undergone auditing.

This library is usable under no_std, via alloc, when the default features are
disabled.

## Provenance

- **Origin.** serai's `crypto/schnorr` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `schnorr-signatures` 0.5.3 (2026-07-26). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `037878e1cd9b8dcd0c9bcd1de2f8f4e14233b6a62cd08f34e6c9bade081f52e8`, the checksum the lockfile pinned.
- **Its serai commit.** **Established by content.** The `.crate` carries no packaging record of its commit. Serai `8a1b56a928` (2025-08-19) holds exactly these sources at `crypto/schnorr`, as does its parent change `75964cf6da`; nothing later in serai's history does.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-schnorr` as the workspace crate `shekyl-schnorr`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/schnorr` to this crate from `8a1b56a928`: every later commit on serai's `next` that touches it is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, first-party:** the package is `shekyl-schnorr`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints.
  - serai's manifest named no `rust-version`; the workspace's applies.
  - `src/tests/rfc8032.rs` and `src/tests/mod.rs` take `Ed25519` from `dalek_ff_group` (shekyl-ed25519) in place of `ciphersuite`, as upstream's tests do since `b63ef328` (the same change to both files): shekyl-ciphersuite no longer defines the dalek curves.

In serai, from the audited commit to `8a1b56a928`, newest first (31 commits touching `crypto/schnorr`):

| Commit | Date | Subject |
|---|---|---|
| `8a1b56a9` | 2025-08-19 | Make the transcript dependency optional for schnorr-signatures |
| `75964cf6` | 2025-08-19 | Place Schnorr signature aggregation behind a feature flag |
| `1b37dd29` | 2025-08-19 | Shim std::sync::LazyLock for Rust \< 1.80 |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `9af111b4` | 2024-06-13 | Rust 1.79, cargo update |
| `2a05cf32` | 2024-06-01 | June 2024 nightly update |
| `c2fffb98` | 2023-12-17 | Correct a couple years of accumulated typos |
| `065d314e` | 2023-12-17 | Further expand clippy workspace lints |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `6efc313d` | 2023-11-21 | Add/update msrv for common/*, crypto/*, coins/*, and substrate/* |
| `05dc474c` | 2023-10-31 | Correct std feature-flagging |
| `906d3b9a` | 2023-08-21 | Merge pull request #348 from serai-dex/current-crypto-crates |
| `e319762c` | 2023-08-21 | use half-aggregation for tm messages (#346) |
| `dd523b22` | 2023-08-08 | Correct transcript minimum version requirements |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `93b1656f` | 2023-07-08 | Meaningful changes from aggressive-clippy |
| `6267acf3` | 2023-07-01 | Add a message queue |
| `227176e4` | 2023-05-13 | Correct various no_std definitions |
| `09d96822` | 2023-04-24 | Document a pair of panics requiring 256 GB of RAM/4 GB of a context |
| `1e448dec` | 2023-04-22 | Add no_std support to transcript, dalek-ff-group, ed448, ciphersuite, multiexp, schnorr, and monero-generators |
| `47be373e` | 2023-03-28 | Resolve #268 by adding a Zeroize to DigestTranscript which writes a full block |
| `79aff5d4` | 2023-03-28 | ff 0.13 (#269) |
| `952cf280` | 2023-03-20 | Bump crate versions |
| `8d4d630e` | 2023-03-20 | Fully document crypto/ |
| `df2bb79a` | 2023-03-20 | Clarify further changes have not been audited |
| `ab1e5c37` | 2023-03-16 | Don't use a relative link to link to the audit |
| `0d4b66dc` | 2023-03-16 | Bump package versions |
| `4ed819fc` | 2023-03-16 | Document crypto crates with audit notices |
| `caf37527` | 2023-03-16 | Merge branch 'develop' into crypto-tweaks |
| `375887bb` | 2023-01-11 | Update licenses |
