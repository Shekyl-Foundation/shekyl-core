# Multiexp

A multiexp implementation for ff/group implementing Straus and Pippenger. A
batch verification API is also available via the "batch" feature, which enables
secure multiexponentiation batch verification given a series of values which
should sum to the identity, identifying which doesn't via binary search if they
don't.

This library was
[audited by Cypher Stack in March 2023](https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf),
culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06).
Any subsequent changes have not undergone auditing.

This library is usable under no-`std` and no-`alloc`. With the `alloc` feature,
the library is fully functional. Without the `alloc` feature, the `multiexp`
function is shimmed with a serial implementation.

## Provenance

- **Origin.** serai's `crypto/multiexp` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `multiexp` 0.5.2 (2026-09-18). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `04d18b701213424f6cc2800ee2ff6159c3bc9c79910a2bcd31e09895d06feada`, the checksum the lockfile pinned.
- **Its serai commit.** **Established by content.** The packaging record names commit `0c40ff023954600757d62f08ea89433c3ff0431b`, dirty, at a repository's root; no public serai history holds that commit. Serai `b26ac40677` (2026-09-18, the day of publication) holds exactly these sources at `crypto/multiexp`.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-multiexp` as the workspace crate `shekyl-multiexp`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** `rust/UPSTREAM_WATCH.toml` maps serai's `crypto/multiexp` to this crate. Every commit on serai's `next` from `b26ac40677` to `37161c1146` that touches it is read below ("Upstream commits read"); every later one is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-06:** the constant-time `straus` and `pippenger` wipe every value their secret
  windows select, as they already wiped the window and bucket vectors: Straus's `elem_to_add`
  (the table entry a window picks, which names the window against the public table) and
  Pippenger's `bucket` and `intermediate_sum` are `Zeroizing`. No line moves, and the arithmetic
  is unchanged; only the provers call these (verification is `multiexp_vartime`), so no
  verification cost moves.
- **2026-12-05, from upstream:** `BatchVerifier` is bounded by `PrimeGroup` (`c1913f2`, in the table
  below): in a group with a cofactor a torsion term can vanish under a batch weight. Every Shekyl
  caller already instantiates it over a prime-order group, so the workspace builds unchanged.
- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, Part C (CA-1):** the tests' second group was secp256k1 (`k256`, a dev-dependency that carried `crypto-bigint` 0.5). It is replaced by the Helios and Selene points of `shekyl-helioselene` (`test_helios`, `test_selene`; the ignored benchmark runs on Helios), the cycle FCMP++ runs multiexp over. The crate's code is unchanged.
- **2026-12-04, first-party:** the package is `shekyl-multiexp`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints]`).
  - One scoped allow for the workspace lints, with its reason; no code changed for a lint: `clippy::manual_is_multiple_of` on `src/tests/batch.rs`'s `test_batch`, whose sampling is serai's `x % n == 0`.


In serai, from the audited commit to `b26ac40677`, newest first (47 commits touching `crypto/multiexp`):

| Commit | Date | Subject |
|---|---|---|
| `b26ac406` | 2026-09-18 | Replace Pippenger array iteration with addition -\> array iteration, then addition, array iteration |
| `bc1bf4fd` | 2026-08-30 | Perform MSRV checks against a minimal lockfile (#1255) |
| `daa2513d` | 2026-06-29 | `cargo update` |
| `e509c4f7` | 2026-06-27 | Misc cryptography documentation tweaks |
| `3a5d4f23` | 2026-04-19 | Add `cargo-lints` into the CI |
| `f6f487b4` | 2026-04-09 | Initialize `cargo vet` |
| `5c2ffda7` | 2026-04-01 | Fix <https://github.com/serai-dex/serai/issues/677> |
| `d945b539` | 2026-03-23 | Enable various CIs for `next-polkadot-sdk` (#767) |
| `7de494db` | 2026-03-18 | CoC, DCO, clarify licensing, update copyright acknowledgements |
| `50a705e0` | 2026-01-03 | 2026 :tada: |
| `6d844aaf` | 2025-12-18 | Enable more clippy lints |
| `4d167417` | 2025-12-17 | Rust 1.92, update `clippy` policies |
| `87ee879d` | 2025-11-04 | `doc_auto_cfg` -\> `doc_cfg` |
| `be68e275` | 2025-09-18 | Tweak `multiexp` to compile on `core` |
| `d6d96fe8` | 2025-09-18 | Correct `std-shims` feature flagging |
| `3bd48974` | 2025-09-18 | Add missing `alloc` feature to `multiexp`'s use of `zeroize` |
| `2f833dec` | 2025-08-26 | Add job to competently check MSRVs |
| `e3e41324` | 2025-08-25 | Update licenses |
| `8c366107` | 2025-08-23 | Merge branch 'develop' into next |
| `677a2e57` | 2025-08-20 | Fix zeroization timeline in multiexp, cargo machete |
| `17c1d5cd` | 2025-08-19 | Tweak multiexp to Zeroize points when invoked in constant time, not just scalars |
| `1b37dd29` | 2025-08-19 | Shim std::sync::LazyLock for Rust \< 1.80 |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `cb906242` | 2025-01-18 | 2025 nightly |
| `8013c561` | 2024-12-08 | Add/correct msrv labels |
| `9af111b4` | 2024-06-13 | Rust 1.79, cargo update |
| `c2fffb98` | 2023-12-17 | Correct a couple years of accumulated typos |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `b296be85` | 2023-11-25 | Replace bincode with borsh (#452) |
| `a2089c61` | 2023-11-03 | November 2023 - Rust Nightly Update (#413) |
| `05dc474c` | 2023-10-31 | Correct std feature-flagging |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `93b1656f` | 2023-07-08 | Meaningful changes from aggressive-clippy |
| `227176e4` | 2023-05-13 | Correct various no_std definitions |
| `1e448dec` | 2023-04-22 | Add no_std support to transcript, dalek-ff-group, ed448, ciphersuite, multiexp, schnorr, and monero-generators |
| `92ad689c` | 2023-04-15 | cargo update |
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

### Upstream commits read

The upstream watch maps serai's `crypto/multiexp` to this crate from `b26ac40677`. These are the
commits on serai's `next` up to `37161c1146` that touch it, each ported or recorded here.

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `c1913f2` | Bounds `BatchVerifier` by `PrimeGroup` in place of `Group`. `group` requires a prime-field scalar, so a group with a cofactor (curve25519-dalek's `EdwardsPoint`) has points the scalars cannot fully reach: a torsion term in an invalid statement vanishes under a weight that is a multiple of its order, and a batch can accept what a single verification refuses. Reported through Immunefi. | Yes: ported (the `PrimeGroup` bound on `BatchVerifier`, its two impl blocks, `flat` and the batch test). Every Shekyl instantiation is already over a `PrimeGroup` type, so no caller changes. |
| `1ca770f` | Serai issue 1290, zeroes need not be a valid value: `BatchVerifier` holds a plain `Vec` with a hand-written `Zeroize` that clears it, in place of a derive over `Zeroizing<Vec<_>>`, and its `Id` no longer needs `Zeroize`; `flat` drops the bound; a `subtle` import is feature-gated. | No: Shekyl's `BatchVerifier` zeroizes to an empty verifier, which is a valid one, and it wipes on drop through `Zeroizing`, which upstream's `Vec` no longer does. Its statements are public: proof and signature verification. |
