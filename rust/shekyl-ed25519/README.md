# Dalek FF/Group

`ff`/`group` bindings around curve25519-dalek and an implementation of the
`2^{255}-19` field.

This library was
[audited by Cypher Stack in March 2023](https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf),
culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06).
Any subsequent changes have not undergone auditing.

This library is usable under `no_std`.

## Provenance

- **Origin.** serai's `crypto/dalek-ff-group` (upstream: `serai-dex/serai`), by Luke Parker, MIT (`LICENSE`,
  unchanged), published on crates.io as `dalek-ff-group` 0.5.0 (2025-09-03). Shekyl took it from crates.io: the
  `.crate` whose SHA-256 is `26103554e8f7857b6015a4a9ef551c6ce0669f6caa040785d4394bf52041ccaf`, the checksum the lockfile pinned.
- **Its serai commit.** **Not established.** The packaging record names commit `54d13f750136d29cc278cbfcbe98ffb061f38be8`, dirty, at a repository's root; no public serai history holds it, and no commit in serai's branches or pull-request refs holds these sources. The nearest serai state before publication, `9dddfd91` (2025-08-25), has the same `src/field.rs` and `LICENSE`; `src/lib.rs` differs in 280 lines (the Ed25519 and Ristretto groups are wrapped differently), `src/ciphersuite.rs` in 11 and `README.md` in 6. Those differences have no public origin and no audit. Since 2026-12-06 they are Shekyl code: the point wrapper in `src/lib.rs` was reviewed line by line and its decoders' refusals are tested (the 2026-12-06 entry below). The changes below run to `9dddfd91`.
- **First-party since 2026-12-04** (the first-party round, Part B; Rick's brief of that date). It lives
  at `rust/shekyl-ed25519` as the workspace crate `shekyl-ed25519`, under the workspace lints. Upstream changes are read and
  ported by review; nothing syncs it automatically.
- **The upstream watch.** Its serai commit is not established, so `rust/UPSTREAM_WATCH.toml` watches its crates.io package: a release after `dalek-ff-group` 0.5.0 is listed for reading.
- Each source file starts with a provenance comment saying the same.

### The audit

Cypher Stack audited serai's `/crypto` folder up to commit `669d2dbffc` (2023-03-15), excluding the
`ed448` crate, ciphersuite's `Ed448` and dleq's experimental feature: `Audit.pdf` in serai's
[audit folder](<https://github.com/serai-dex/serai/tree/f483295da99c35267372d2d8b1c965b4e2dc81c1/audits/crypto/Cypher%20Stack%20March%202023>), with its provenance at
<https://github.com/cypherstack/serai-audit>. Nothing since that commit has been audited.

### Every change since the audited commit

In Shekyl, newest first:

- **2026-12-07, `from_bytes` refuses every non-canonical encoding (Rick's ruling of that date):** of the forty
  non-canonical encodings, three passed dalek's decode and the torsion test, each to the identity: `y = p + 1`
  under either sign bit, and `y = 1` under a set one. `from_bytes` now takes the identity only from its
  canonical encoding, so `EdwardsPoint` means a prime-order point read from its canonical encoding, and a path
  that decodes through it inherits no gap. The test is one more `Choice` in the `CtOption`: the decoded point
  against the identity (dalek's projective comparison, four field multiplications) and the bytes against the
  identity's encoding (32 bytes), beside a decode that takes a square root and a torsion test that multiplies
  by the group order. `tests::every_non_canonical_encoding_is_refused` asserts all forty are refused, and
  `tests::three_non_canonical_encodings_pass_the_decode_and_the_torsion_test` pins the three only this test
  refuses.
  - Consensus behaviour does not change: every consensus path that reads untrusted bytes refused these three
    already. `Ciphersuite::read_G` re-encodes proof points, and keeps doing so because it is generic over every
    group; output keys, key images and commitments decode through `shekyl-ct-balance`, and the PQC leaf
    commitment through `pqc_leaf_point_valid`.
  - Two wallet decodes read bytes with dalek directly, because a padding slot holds a point outside the
    subgroup on purpose (CA-7): a daemon's chunk slots (`shekyl-fcmp`'s `slot_point_to_selene_scalar`) and the
    prover's inputs (`decompress_leaf_point`). On a real slot neither takes a non-canonical encoding: the three
    that pass the torsion test decode to the identity, which `to_xy` and `Output::new` refuse. On a padding slot
    the point is read, never its encoding.
- **2026-12-06, the point wrapper reviewed (Rick's ruling of that date):** `src/lib.rs`, whose differences from
  serai have no public origin, was reviewed line by line and is treated as unaudited Shekyl code. `EdwardsPoint`'s
  field is private: a value is decoded and tested (`GroupEncoding::from_bytes`), taken from a dalek point and
  tested (`EdwardsPoint::from_dalek`), or taken untested (`EdwardsPoint::from_dalek_unchecked`), which every
  caller justifies. The FCMP++ generators are `shekyl_curve_generators::ed25519`'s statics. The one-use
  `dalek_group!`, `deref_borrow!`, `constant_time!` and `math_neg!` macros are written out, which drops two
  parameters that were never read. The crate-level `allow(deprecated)` and `allow(clippy::redundant_closure_call)`,
  and `Hash`'s two lint allows, guarded nothing and are gone. `from_bytes`'s comment pointing at a note that no
  longer exists now says what the line does. No behaviour changes.
  - `src/tests/` tests the decoders' refusals. A point with a torsion component is refused by `from_bytes` and
    `from_dalek`: the eight-torsion points, alone and added to prime-order points. The identity decodes from
    its canonical encoding, as a group's encoding must; refusing it is the caller's rule (an output key, a key
    image). The non-canonical encodings are enumerated whole, against a re-encoding oracle: `y = p + k` for
    `k` up to 18 under either sign bit, and a set sign bit over `x = 0`, forty in all.

- **2026-12-05:** the Ed25519 and Ristretto suites' `hash_to_F` stream the dst and the data into
  SHA-512 in place of hashing `[dst, data].concat()`. FROST's `random_nonce` hashes the secret share
  as the data, and the concatenation was a heap copy of it freed unwiped. The scalar is unchanged:
  both suites' pinned vectors pass.
- **2026-12-05:** the crate root denies `unsafe_code` (rule 125 of shekyl-core); the crate has no `unsafe`, so no code
  changes.
- **2026-12-04, crypto-bigint 0.5's removal (`CA-1`, the first-party round's Part C):** `FieldElement`'s
  arithmetic is fiat-crypto 0.2.9's `curve25519_64` (formally verified), not crypto-bigint 0.5's
  `Residue`. An element is five 51-bit limbs, `[u64; 5]`, 40 bytes where it was 32.
  - Products are `carry_mul` and `carry_square`; `add`, `sub` and `opp` are each followed by `carry`.
  - Every conditional select and mask goes through `shekyl-ct-barrier`: `conditional_select` builds its
    mask with `value_barrier_u64`, and fiat's `fiat_25519_to_bytes` is copied into `src/fiat.rs` with its
    one `cmovznz` replaced by a mask built through the barrier. fiat's `selectznz` is not called.
  - A value has more than one limb representation, so `ct_eq`, `PartialEq`, `is_zero` and `is_odd`
    read the canonical bytes (`to_repr`). `from_repr` refuses a non-canonical encoding as before.
  - `wide_reduce` folds the high 256 bits as `low + 38 * high`, in place of `U512::rem`.
  - One API change: `FieldElement::from_u256` takes the integer as 32 little-endian bytes, where it took
    crypto-bigint's `U256`. A new `const fn from_be_hex` builds constants. Every other signature and
    every encoding is unchanged; `tests/field-equivalence/` checks the field against 0.5.0's on a million
    random inputs per operation and the edge values.

- **2026-12-04, first-party:** the package is `shekyl-ed25519`, and Shekyl's crates import it by that name. Each
  file gains its provenance comment, and the code is formatted with shekyl-core's rustfmt style rather
  than serai's (whitespace and import order only). The manifest names shekyl-core as its repository and
  takes the workspace's `rust-version` and lints in place of serai's own lint tables (`[lints.clippy]`).
  - serai's `.rustfmt.toml`, which the published crate carried, is removed: its options need a nightly rustfmt, and the crate formats with shekyl-core's `rust/rustfmt.toml` like every other.


In serai, from the audited commit to `9dddfd91`, newest first (43 commits touching `crypto/dalek-ff-group`):

| Commit | Date | Subject |
|---|---|---|
| `a7c77f8b` | 2025-08-23 | repr(transparent) on dalek_ff_group::FieldElement |
| `da3095ed` | 2025-08-22 | Remove `FieldElement::from_square` |
| `b63ef328` | 2025-08-20 | Smash Ciphersuite definitions into their own crates |
| `38bda1d5` | 2025-08-20 | dalek_ff_group::FieldElement: FromUniformBytes\<64\> |
| `2bc2ca69` | 2025-08-20 | Implement FromUniformBytes\<64\> for dalek_ff_group::Scalar |
| `f32e0609` | 2025-08-19 | Add warning to dalek-ff-group |
| `cfd1cb3a` | 2025-08-19 | Add FieldElement::wide_reduce to dalek-ff-group |
| `961f46bc` | 2025-08-19 | Add `const fn` to create a dalek-ff-group FieldElement |
| `cc662cb5` | 2025-08-18 | Version bumps, add necessary version specifications |
| `f2563d39` | 2025-08-18 | Correct crypto MSRVs |
| `15a9cbef` | 2025-08-18 | git checkout -f next ./crypto |
| `d0201cf2` | 2024-10-27 | Remove potentially vartime (due to cache side-channel attacks) table access in dalek-ff-group and minimal-ed448 |
| `c0200df7` | 2024-07-15 | Add missing feature flag to dalek-ff-group |
| `a41329c0` | 2024-04-23 | Update clippy now that redundant imports has been reverted |
| `c2fffb98` | 2023-12-17 | Correct a couple years of accumulated typos |
| `ea3af281` | 2023-12-17 | Add workspace lints |
| `360b264a` | 2023-11-04 | Remove unused dependencies |
| `05dc474c` | 2023-10-31 | Correct std feature-flagging |
| `6f8a5d0e` | 2023-09-12 | Sane char_le_bits |
| `24bdd7ed` | 2023-09-12 | Bump dalek-ff-group version |
| `aa724c06` | 2023-09-12 | Start relying on curve25519-dalek's group feature |
| `906d3b9a` | 2023-08-21 | Merge pull request #348 from serai-dex/current-crypto-crates |
| `8973eb8a` | 2023-08-20 | fmt + deny |
| `34c69743` | 2023-08-17 | Merge branch 'dalek-4.0' into develop |
| `fa406c50` | 2023-08-08 | Update crypto/ package versions |
| `38ad1d4b` | 2023-08-02 | Add msrv definitions to common and crypto |
| `044b299c` | 2023-08-01 | cargo +nightly fmt (again) |
| `53d86e2a` | 2023-08-01 | Latest clippy |
| `23e1c976` | 2023-07-23 | dalek 4.0 |
| `93b1656f` | 2023-07-08 | Meaningful changes from aggressive-clippy |
| `1e448dec` | 2023-04-22 | Add no_std support to transcript, dalek-ff-group, ed448, ciphersuite, multiexp, schnorr, and monero-generators |
| `ee65e4df` | 2023-04-20 | Resolve #68 |
| `47be373e` | 2023-03-28 | Resolve #268 by adding a Zeroize to DigestTranscript which writes a full block |
| `79aff5d4` | 2023-03-28 | ff 0.13 (#269) |
| `952cf280` | 2023-03-20 | Bump crate versions |
| `8d4d630e` | 2023-03-20 | Fully document crypto/ |
| `df2bb79a` | 2023-03-20 | Clarify further changes have not been audited |
| `9952c67d` | 2023-03-17 | Update crypto-bigint to 0.5 |
| `ab1e5c37` | 2023-03-16 | Don't use a relative link to link to the audit |
| `0d4b66dc` | 2023-03-16 | Bump package versions |
| `4ed819fc` | 2023-03-16 | Document crypto crates with audit notices |
| `caf37527` | 2023-03-16 | Merge branch 'develop' into crypto-tweaks |
| `375887bb` | 2023-01-11 | Update licenses |
