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
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/dkg` to this crate from `104c0d4492`: every later commit on serai's `next` that touches it is listed for reading.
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
