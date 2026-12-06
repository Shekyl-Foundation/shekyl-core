# Ciphersuite

Ciphersuites for elliptic curves premised on ff/group.

This library, except for the not recommended Ed448 ciphersuite, was
[audited by Cypher Stack in March 2023](https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf),
culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06).
Any subsequent changes have not undergone auditing.

This library is usable under no_std. The `alloc` and `std` features enable
reading from the `io::Read` trait, shimmed by `std-shims` under `alloc`.

### Secp256k1/P-256

Secp256k1 and P-256 are offered via [k256](https://crates.io/crates/k256) and
[p256](https://crates.io/crates/p256), two libraries maintained by
[RustCrypto](https://github.com/RustCrypto).

Their `hash_to_F` is the
[IETF's hash to curve](https://www.ietf.org/archive/id/draft-irtf-cfrg-hash-to-curve-16.html),
yet applied to their scalar field.

### Ed25519/Ristretto

Ed25519/Ristretto are offered via
[dalek-ff-group](https://crates.io/crates/dalek-ff-group), an ff/group wrapper
around [curve25519-dalek](https://crates.io/crates/curve25519-dalek).

Their `hash_to_F` is the wide reduction of SHA2-512, as used in
[RFC-8032](https://www.rfc-editor.org/rfc/rfc8032). This is also compliant with
the draft
[RFC-RISTRETTO](https://www.ietf.org/archive/id/draft-irtf-cfrg-ristretto255-decaf448-05.html).
The domain-separation tag is naively prefixed to the message.

### Ed448

Ed448 is offered via [minimal-ed448](https://crates.io/crates/minimal-ed448), an
explicitly not recommended, unaudited, incomplete Ed448 implementation, limited
to its prime-order subgroup.

Its `hash_to_F` is the wide reduction of SHAKE256, with a 114-byte output, as
used in [RFC-8032](https://www.rfc-editor.org/rfc/rfc8032). The
domain-separation tag is naively prefixed to the message.

## Provenance

- **Origin.** serai's `crypto/ciphersuite` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `ciphersuite` 0.4.2 (2025-08-20). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `2ae44ce6224d75ced726e5597265b8f334b9bf4767b8b42e058f2304005d8475`, the checksum the lockfile pinned.
- **Its serai commit.** **Established.** The packaging record names serai `900a6612d79ae6e884b1b2a13926ff3ce3484d9a`, dirty, at `crypto/ciphersuite`; that commit holds exactly these sources.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-ciphersuite` as the workspace crate `shekyl-ciphersuite`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/ciphersuite` to this crate. Every commit on serai's `next` from `900a6612d7` to `f483295da9` that touches it is read below ("Upstream commits read"); every later one is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. The audit excluded its `Ed448` ciphersuite. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, first-party:** the package is `shekyl-ciphersuite`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints.clippy]`, `[lints.rust]`).
  - Its Ed25519 and Ristretto ciphersuites, with the `dalek`, `ed25519` and `ristretto` features and the dalek-ff-group 0.4 dependency, are removed: shekyl-ed25519 defines both (the same code and tests), as upstream's `b63ef328` arranged.

In serai, from the audited commit to `900a6612d7`, newest first (32 commits touching `crypto/ciphersuite`):

| Commit | Date | Subject |
|---|---|---|
| `900a6612` | 2025-08-19 | Use std-shims to reduce flexible-transcript MSRV to 1.66 |
| `d407e35c` | 2025-08-19 | Fix Ciphersuite feature flagging |
| `ddbc32de` | 2025-08-19 | Update ciphersuite/dkg MSRVs |
| `1e024012` | 2025-08-19 | Shim LazyLock when before 1.70 |
| `f6d4d1b0` | 2025-08-19 | Remove unused import, fix dirty Cargo.lock |
| `1b37dd29` | 2025-08-19 | Shim std::sync::LazyLock for Rust \< 1.80 |
| `ca85f9ba` | 2025-08-19 | Remove the poorly-designed reduce_512 API |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `2b23252b` | 2023-12-23 | Add derive feature to Zeroize in crypto/ciphersuite |
| `c2fffb98` | 2023-12-17 | Correct a couple years of accumulated typos |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `6efc313d` | 2023-11-21 | Add/update msrv for common/*, crypto/*, coins/*, and substrate/* |
| `797604ad` | 2023-11-19 | Replace usage of `io::Error::new(io::ErrorKind::Other, ` with `io::Error::other` |
| `05dc474c` | 2023-10-31 | Correct std feature-flagging |
| `dd523b22` | 2023-08-08 | Correct transcript minimum version requirements |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `93b1656f` | 2023-07-08 | Meaningful changes from aggressive-clippy |
| `6267acf3` | 2023-07-01 | Add a message queue |
| `227176e4` | 2023-05-13 | Correct various no_std definitions |
| `029b6c53` | 2023-05-09 | Use U448 for Ed448 instead of U512 |
| `1e448dec` | 2023-04-22 | Add no_std support to transcript, dalek-ff-group, ed448, ciphersuite, multiexp, schnorr, and monero-generators |
| `92ad689c` | 2023-04-15 | cargo update |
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

The upstream watch maps serai's `crypto/ciphersuite` (bar its `kp256` folder) to this crate from `900a661`; these are the commits on serai's `next` up to `f483295` that touch that path, each ported here or recorded with its reason.
The watch reads `next`'s first-parent line, so the commits a merge brought onto it are read too, each listed just before its merge.

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `8013c56` | Raises the crate's MSRV to 1.80. | No: upstream's MSRV. This crate takes the workspace's `rust-version`. |
| `2bc880e` | Adds `Ciphersuite::reduce_512` and its implementations, and documents when the provided `read_G` is safe. | Nothing to take: `900a661` holds the `read_G` comment, and upstream removed `reduce_512` (`ca85f9b`) before `900a661`. |
| `b63ef32` | Moves the suites out of the crate: Ed25519 and Ristretto to dalek-ff-group, Ed448 to minimal-ed448, secp256k1 and P-256 to a new `ciphersuite-kp256`. | In part: Ed25519 and Ristretto live in shekyl-ed25519 (2026-12-04, above). Ed448, secp256k1 and P-256 stay here, behind features that only shekyl-frost's `ed448`, `p256` and `secp256k1` enable, and no Shekyl crate turns those on. |
| `2bc2ca6` | Bumps the version to 0.4.2. | Nothing to take: the 0.4.2 package Shekyl took carries it. |
| `8c36610` | The merge of serai's `develop` into `next`. | Nothing of its own: the commits it brought are read on their own. Its tree at this path is `develop`'s, so the state of `8013c56` and `2bc880e` gave way to `900a661`'s, which Shekyl holds. |
| `e3e4132` | Updates the licence years. | No: this crate keeps the `LICENSE` its sources were published under. |
| `da19075` | Makes `std` imply `alloc` and gates the readers on `alloc` alone. | No: the same builds. Shekyl's `cfg(any(feature = "alloc", feature = "std"))` already gives `read_F` and `read_G` under `std`. |
| `12cfa6b` | Raises the MSRV to 1.73. | No: upstream's MSRV. |
| `90bc364` | Replaces `hash_to_F(dst, msg)`, which each suite implemented and could do by prefixing the tag naively, with a provided `hash_to_F(data)`: the hash's whole output, reduced with `ff::FromUniformBytes`, with no tag. The suites' own functions move to modular-frost. Moves to digest 0.11. | No: upstream's API direction. Every Shekyl `hash_to_F` reduces a full-width hash (SHA-512 or Blake2b-512 into scalars of 253 to 255 bits, SHAKE256's 114 bytes into Ed448's, 48 bytes of IETF `hash_to_field` for secp256k1 and P-256), so none is biased. The tags Shekyl passes are FROST's `rho`, `nonce` and `chal` after the curve's context, as RFC 9591 defines H1, H3 and H2; none is a prefix of another, so the prefixing is not ambiguous. Upstream's modular-frost hashes the same bytes. |
| `e2dc5db` | Adds `digest/alloc` to the `alloc` feature. | No: upstream's feature wiring. This crate uses no allocating digest API. |
| `a141dea` | Splits `Ciphersuite` into `WrappedGroup`, `Id`, `WithPreferredHash`, `GroupCanonicalEncoding` and `GroupIo`, drops `random_nonzero_F` and `H`'s `SecureDigest` bound, and decodes points through `from_canonical_bytes`, which compares the re-encoding in constant time. | No: upstream's API direction. `from_canonical_bytes` accepts exactly the points Shekyl's `read_G` accepts, so it fixes nothing here. |
| `95909d8` | Makes `std-shims` a required dependency and offers the readers without `alloc`. | No: upstream's feature layout for its split traits. |
| `87ee879` | `doc_auto_cfg` becomes `doc_cfg`. | No: it applies only under `--cfg docsrs`, which Shekyl's builds and CI do not set. |
| `55e845f` | The same patch as `95909d8`, on serai's `next-polkadot-sdk` branch. | No: as `95909d8`. |
| `4d16741` | Makes the crate `no_std` unconditionally and moves lint allowances to `#[expect]`, under Rust 1.92's clippy. | No: upstream's lint policy. This crate is under the workspace lints. |
| `50a705e` | Updates the licence years. | No: as `e3e4132`. |
| `ae625e0` | `cargo update`: the digest requirement. | No: digest 0.11, which this crate does not use. |
| `7de494d` | Names the copyright holders "Serai Contributors" in `LICENSE`. | No: as `e3e4132`. |
| `d945b53` (#767) | Removes the dev-dependencies, the suites' tests having gone. | No: this crate still tests its Ed448, secp256k1 and P-256 suites. |
| `c0e8f0d` | The merge of serai's `next-polkadot-sdk` into `next`. | Nothing of its own: the commits it brought are read on their own. The two merges of `next` into that branch it carries (`3541197`, `6561375`) have none either. |
| `e509c4f` | Documentation, with `missing_docs` denied; drops `PartialEq`, `Eq` and `Zeroize` from `WrappedGroup`'s bounds; `hash_to_F` takes `impl AsRef<[u8]>` and the readers take `impl io::Read`. | No: upstream's API direction, and documentation of it. |
| `bc1bf4f` (#1255) | Edition 2024, dependency requirements written without `^`, and an explicit `tap` 1.0.1 for the minimal-versions MSRV check. | No: upstream's packaging. This crate takes the workspace's edition and lockfile. |
| `f736595` | Removes the `'static + Send + Sync + Copy + Debug` bounds from `WrappedGroup` and `Send` from `H`. | No: upstream's API direction. |
