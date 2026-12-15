# Full-Chain Membership Proofs

An implementation of the membership proof from
[FCMP++](https://github.com/kayabaNerve/fcmp-ringct/blob/develop/fcmp%2B%2B.pdf),
which inputs a re-randomized key, re-randomized linking tag generator, a
Pedersen commitment to the linking tag generator, and an amount commitment
before verifying there is a known de-re-randomization for a member of a Merkle
tree.

## Soundness assumption (Shekyl, `A5-12`)

Every statement this crate proves — tree membership, the key-image and
commitment re-randomisations, and Shekyl's `PL-D3` leg that opens the spent
leaf's PQC commitment `CM = K + r·J` to the verifier-supplied point `K` — is an
argument of knowledge under Generalized Bulletproofs, whose soundness rests on
the **discrete-logarithm assumption** in the Helios / Selene / Ed25519 groups
(the generators are NUMS; a prover who knows a discrete-log relation between
them can forge). It is therefore **classically sound only**: an adversary with
a discrete-log oracle can prove membership of a leaf it does not own and can
open any leaf's `CM` to any `K` of its choosing. The post-quantum authority of
a Shekyl spend does **not** come from this crate; it comes from the ML-DSA-65
signature under the revealed key, whose binding to the spent leaf this crate
provides only against a classical prover
(`docs/design/FCMP_SPEND_LINKABILITY.md` §4, `PL-D2`; `PL-D4` names the
successor mechanism).

## Provenance

- **Origin.** monero-oxide's `crypto/fcmps` (upstream: `monero-oxide/monero-oxide`), by Luke Parker,
  MIT (`LICENSE`, unchanged), published as `full-chain-membership-proofs`. Shekyl carried it as
  vendored code from its fork, `Shekyl-Foundation/monero-oxide`, last at fork commit `100473a166`
  (fork PR #13's merge). Unlike the other crates, this copy was never a mirror of the fork: it is
  Shekyl's PL-D3 fork of `fcmps`, and upstream changes were ported into it by hand.
- **First-party since 2026-12-04** (the first-party round, Rick's brief of that date). It lives at
  `rust/shekyl-fcmp-membership` as the workspace crate `shekyl-fcmp-membership`, under the workspace
  lints. Upstream changes are read and ported by review, as `rust/UPSTREAM_WATCH.toml` lists them;
  nothing syncs it automatically. `shekyl-fcmp-proofs` re-exports it as its module `fcmps`.
- Each source file starts with a provenance comment saying the same.

### The audit, and what it does not cover

**Veridise** audited the `fcmps` folder (`src`, with the circuit abstraction and the EC gadgets) at
commits `78754718` to `6dc3332b` of `kayabaNerve/fcmp-plus-plus` (April to May 2025; report of
2025-06-03): <https://veridise.com/audits-archive/company/monero-research-lab/magic-grants-monero-fcmp-2025-06-03>. The non-interactive gadgets were formally verified with Picus; the interactive
gadgets had security proofs written.

**Shekyl's additions are not audited**, and are maintained as Shekyl's own code: the PL-D3 leaf shape
(the fourth leaf scalar is the x coordinate of a Pedersen commitment `CM = K + r·J` to the spent key's
PQC key, opened in the circuit), `KBlind` (the blind `r` over `J`, the one blind reused on every spend,
as its documentation says) and the `UnusableDivisor` plumbing.

### Every change since the audited commit

Since `6dc3332b`, newest first. The full list is in git; this is every change by origin.

- **2026-12-11, first-party:** `incomplete_add_pub`'s inherited `// TODO: Do we need to constrain c
  on-curve? That may be redundant` (`src/gadgets/mod.rs`) becomes a doc comment giving the answer, no:
  `c` is an `OnCurve`, and the addition's constraints make it `a + b` (`shekyl-ec-gadgets`' README,
  "Why the added point is not constrained again"). A comment only; no constraint changes.
- **2026-12-04, upstream `676a83a` (their #208), ported:** with the EC gadgets' arrays boxed, the
  tape's `append_dlog` returns the discrete logarithm's variables boxed, and `append_divisor` builds the
  divisor's boxed arrays from the variables (`src/tape.rs`, audited). Types only; the pinned proof is
  unchanged. `append_dlog` takes upstream's own `#[allow(clippy::type_complexity)]`, with a reason.
- **2026-12-04, first-party.** The package is `shekyl-fcmp-membership`. Its imports of the crates that
  left the vendored set with it name their new libraries: `shekyl_gbp` (was `generalized_bulletproofs`;
  `src/circuit.rs`, `lib.rs`, `params.rs`, `tape.rs`, `tree.rs`, `tests.rs`), `shekyl_gbp_circuit`
  (`src/circuit.rs`), `shekyl_ec_gadgets` (`src/gadgets/interactive.rs`), `shekyl_ec_divisors` (`src/lib.rs`,
  `params.rs`, `prover/blinds.rs`, `prover/mod.rs`, `tape.rs`, `tests.rs`) and, in the tests,
  `shekyl_helioselene`. Each file gains its provenance comment. The workspace lints:
  - `src/tests.rs` takes a scoped `#![allow(clippy::manual_is_multiple_of)]` for an inherited line;
  - two PL-D3 lines, Shekyl's own, are fixed as upstream already writes them: `prover/mod.rs` names the
    per-input branch pair as `type BranchPair` (the same type), and the PL-D3 tests pass
    `core::slice::from_ref(&input)` in place of `&[input.clone()]`.
- **2026-11-30, CA-7 (`a2020babe7`, shekyl-core #1609):** PL-D3's own `Path::opening_matches_chunk`
  compares every leaf in constant time (`ct_eq` on all four members, folded into one `Choice`), so
  nothing depends on the spent output's position (`CRYPTO_AUDIT.md` §7).
- **2026-09-14 to 2026-11-29, Shekyl's PL-D3 fork and its ports, in shekyl-core:**
  - PL-D3 (`20738bf714`, `b16b7930db`, `cb8d4fa820`): the leaf's fourth scalar becomes the PQC key's
    Pedersen commitment, opened in the circuit; the extra-scalar generic and the hash-era leaf names
    retired.
  - The prover's multiexp selects in constant time (`6cc4130c2f`, the fork's PR #8).
  - The prover proves only what it opened (`54c8df4103`, the fork's PR #9).
  - Upstream's 2026-11-26 commits (`cb4cf8daaf`): blinds single-use and without `Clone`, the tape
    stores `Box`, tests raise the recursion limit to 256.
  - `UnusableDivisor` (`249412e594`, the fork's PR #13) and `KBlind`'s documentation (`c60168347e`).
  - `Fcmp::proof_size` is a `const fn` (`6996d65124`, the fork's PR #11).
- **2026-04 to 2026-06, in shekyl-core:** review and clippy fixes across the FCMP++ crates
  (`c1f60a3f1d`, `14d8c9ab62`, `44fe03453d`), then the re-pin to upstream's tip with the Shekyl delta
  (the fork's extra-leaf scalar support, `ad1d06c`) re-applied (`0b56e063ad`).
- **2025-08-20 to 2026-11-26, upstream monero-oxide:** the merge of the FCMP++ crates (`bdc1e87`) and
  `1956ae8`, `051f136`, `1c2f227`, `883f0cd`, `a6f8797`, `9ccce0b`, `7216a2e`, `e11bae5`, `c1ed999`,
  `92af05e`, `3e37924`, `9a22942`, `b4bb6c0`, `cba7117` (the response to Cypher Stack's
  generalized-bulletproofs fix), `8ff1f90`, `f2fa7fb`, `867612d`, `fa72cc3`, `6b73e4d`.
- **2025-05-22 and 2025-07-16, `kayabaNerve/fcmp-plus-plus`:** the response to Veridise's finding
  V-FCMP-VUL-002 (`cebfb4bd`), and branch elements known to be zero padding are no longer scaled into
  their commitments (`9d8d7a14`).
- **Since vendoring:** the code is formatted with shekyl-core's rustfmt style rather than upstream's
  (whitespace only).

