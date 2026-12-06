# Modular FROST

A modular implementation of FROST for any curve with a ff/group API.
Additionally, custom algorithms may be specified so any signature reducible to
Schnorr-like may be used with FROST.

A Schnorr algorithm is provided, of the form (R, s) where `s = r + cx`, which
allows specifying the challenge format. This is intended to easily allow
integrating with existing systems.

This library offers ciphersuites compatible with the
[IETF draft](https://github.com/cfrg/draft-irtf-cfrg-frost). Currently, version
15 is supported.

A variety of testing utilities are provided under the `tests` feature. These
are provided with no guarantees and may have completely arbitrary behavior,
including panicking for completely well-reasoned input.

This library was
[audited by Cypher Stack in March 2023](https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf),
culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06).
Any subsequent changes have not undergone auditing.

In Shekyl it offers FROST over Ed25519 only (the `ed25519` feature, through
`shekyl-ed25519`), the curve the multisig spend signs on. serai's P-256,
secp256k1, Ed448 and Ristretto ciphersuites are removed.

## Provenance

- **Origin.** serai's `crypto/frost` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `modular-frost` 0.11.1 (2026-07-26). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `24faa8d191d82ae1e418a7dc13de3690adf4bf8b23d556f84cb163176eeb5dfc`, the checksum the lockfile pinned.
- **Its serai commit.** **Not established.** The `.crate` carries no packaging record of its commit, and no commit in serai's public history (its branches and its pull-request refs) holds these sources. The nearest is `5e60ea9718` (2025-08-18), which differs in two lines: `src/lib.rs` enables rustdoc's `doc_cfg` in place of `doc_auto_cfg`, and `src/curve/dalek.rs` takes each curve from `dalek_ff_group` in place of `ciphersuite`. Both lines are upstream's later direction (serai `b63ef328` moved the dalek curves out of ciphersuite). The changes below run to `5e60ea9718`.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-frost` as the workspace crate `shekyl-frost`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** Its serai commit is not established, so `rust/UPSTREAM_WATCH.toml` watches its crates.io package: a release after `modular-frost` 0.11.1 is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-05, no Ristretto:** the `ristretto` feature goes, with its ciphersuite (`IetfRistrettoHram`,
  `Ristretto` and the `FROST-RISTRETTO255-SHA512-v1` context) and its IETF vector test and file. No Shekyl
  crate enabled it; the multisig spend signs over Ed25519. `shekyl-ed25519` keeps its Ristretto group,
  which `shekyl-gbp`'s tests use.
- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, Part C (CA-1):** the P-256, secp256k1 and Ed448 ciphersuites go (`src/curve/kp256.rs`, `src/curve/ed448.rs`, their literal tests and IETF vectors), with the `p256`, `secp256k1` and `ed448` features and the `minimal-ed448` dependency. The Ed25519 and Ristretto suites and every algorithm are unchanged.
- **2026-12-04, first-party:** the package is `shekyl-frost`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints.
  - The manifest gains the `[dev-dependencies]` its tests use (hex, serde_json, and the dkg, dkg-dealer and dkg-recovery crates), as serai's manifest at `5e60ea9718` has them: the published 0.11.1 carried none, so its tests did not compile once it was a workspace member. No source changed.
  - Three scoped allows for the workspace lints, each with its reason; no code changed for a lint. `unused_attributes` on the two `#[must_use]` serai places on trait impl methods (`src/algorithm.rs`, `src/tests/nonces.rs`), which rustc ignores there; `unused_imports` on `src/sign.rs`'s `Field` import outside test builds, where only the test-only nonce helper uses it.


In serai, from the audited commit to `5e60ea9718`, newest first (42 commits touching `crypto/frost`):

| Commit | Date | Subject |
|---|---|---|
| `5e60ea97` | 2025-08-18 | Don't offset nonces yet negate to achieve an even Y coordinate |
| `104c0d44` | 2025-08-18 | Rename `ThresholdKeys::secret_share` to `ThresholdKeys::original_secret_share` |
| `cc662cb5` | 2025-08-18 | Version bumps, add necessary version specifications |
| `b6edc94b` | 2025-08-18 | Add dealer key generation crate |
| `e87bbcda` | 2025-08-18 | Have modular-frost compile again |
| `9f84adf8` | 2025-08-18 | Smash dkg into dkg, dkg-\[recovery, promote, musig, pedpop\] |
| `3919cf55` | 2025-08-18 | Extend modular-frost to test with scaled and offset keys |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `92d9e908` | 2025-08-15 | Version bumps for packages that needed to be published for monero-oxide |
| `4f65a0b1` | 2025-08-12 | Remove Clone from ClsagMultisigMask{Sender, Receiver} |
| `9af111b4` | 2024-06-13 | Rust 1.79, cargo update |
| `2a05cf32` | 2024-06-01 | June 2024 nightly update |
| `a25e6330` | 2024-04-21 | Remove DLEq proofs from CLSAG multisig |
| `c2fffb98` | 2023-12-17 | Correct a couple years of accumulated typos |
| `065d314e` | 2023-12-17 | Further expand clippy workspace lints |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `11fdb6da` | 2023-12-10 | Coordinator Cleanup (#481) |
| `6efc313d` | 2023-11-21 | Add/update msrv for common/*, crypto/*, coins/*, and substrate/* |
| `797604ad` | 2023-11-19 | Replace usage of `io::Error::new(io::ErrorKind::Other, ` with `io::Error::other` |
| `79e4cce2` | 2023-11-13 | Explicitly set features in modular-frost |
| `9eaaa7d2` | 2023-09-15 | Document H1's mismatch between the FROST preprint and IETF draft |
| `dd523b22` | 2023-08-08 | Correct transcript minimum version requirements |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `53d86e2a` | 2023-08-01 | Latest clippy |
| `c2f32e78` | 2023-07-19 | Update to FROST v14 |
| `c9bb2845` | 2023-07-13 | Fix the known instance of #295 |
| `93b1656f` | 2023-07-08 | Meaningful changes from aggressive-clippy |
| `ffea02df` | 2023-05-10 | Implement MuSig key aggregation into DKG |
| `5765d1d2` | 2023-05-01 | Update to May's nightly |
| `7a8f8c2d` | 2023-04-24 | Document panic in FROST |
| `79aff5d4` | 2023-03-28 | ff 0.13 (#269) |
| `952cf280` | 2023-03-20 | Bump crate versions |
| `8d4d630e` | 2023-03-20 | Fully document crypto/ |
| `df2bb79a` | 2023-03-20 | Clarify further changes have not been audited |
| `918cce34` | 2023-03-17 | Add a proper error to Bitcoin's SignableTransaction::new |
| `ba82dac1` | 2023-03-16 | Processor (#259) |
| `ab1e5c37` | 2023-03-16 | Don't use a relative link to link to the audit |
| `0d4b66dc` | 2023-03-16 | Bump package versions |
| `4ed819fc` | 2023-03-16 | Document crypto crates with audit notices |
| `caf37527` | 2023-03-16 | Merge branch 'develop' into crypto-tweaks |
| `375887bb` | 2023-01-11 | Update licenses |
