# Generalized Bulletproofs

An implementation of
[Generalized Bulletproofs](<https://github.com/Shekyl-Foundation/monero-oxide/blob/100473a1667e/audits/generalized-bulletproofs/Security%20Proofs.pdf>),
a variant of the Bulletproofs arithmetic circuit statement to support Pedersen
vector commitments.

For the protocol's review and the library's auditing, please see its
[audit folder](<https://github.com/Shekyl-Foundation/monero-oxide/tree/100473a1667e/audits/generalized-bulletproofs>), as vendored.

## Soundness assumption (Shekyl, `A5-12`)

Generalized Bulletproofs is an argument of knowledge whose soundness rests on
the **discrete-logarithm assumption** for the Pedersen generators (the
security proofs above are in that model). A prover holding a discrete-log
relation between generators can forge any statement; the arguments are not
post-quantum sound. Every Shekyl consumer of this crate — the FCMP++
membership proof and its `PL-D3` leaf-commitment opening leg — inherits
exactly this assumption and no stronger one (`docs/design/FCMP_SPEND_LINKABILITY.md`
§4).

## Provenance

- **Origin.** monero-oxide's `crypto/generalized-bulletproofs` (upstream: `monero-oxide/monero-oxide`),
  by Luke Parker, MIT (`LICENSE`, unchanged), published as `generalized-bulletproofs`. Shekyl carried
  it as vendored code from its fork, `Shekyl-Foundation/monero-oxide`, last at fork commit `100473a166`
  (fork PR #13's merge).
- **First-party since 2026-12-04** (the first-party round, Rick's brief of that date). It lives at
  `rust/shekyl-gbp` as the workspace crate `shekyl-gbp`, under the workspace lints. Upstream changes are
  read and ported by review, as `rust/UPSTREAM_WATCH.toml` lists them; nothing syncs it automatically.
- Each source file starts with a provenance comment saying the same.

### The audits

- **Cypher Stack** audited the implementation (Aaron Feickert), with updated security proofs:
  `Audit.pdf` and `Updated Security Proofs.pdf` in the [audit folder](<https://github.com/Shekyl-Foundation/monero-oxide/tree/100473a1667e/audits/generalized-bulletproofs>). The
  report does not name the commit it covered.
- **zkSecurity** reviewed Cypher Stack's drafted fix to the protocol and audited the implementation again,
  at upstream commit `f3660043e0` (2026-05-08):
  <https://reports.zksecurity.xyz/reports/generalized-bulletproofs/>.

### Every change since the audited commit

Since `f3660043e0`, newest first:

- **2026-12-04, first-party:** the package is `shekyl-gbp`, and the crate's integration test imports it
  by that name. Each file gains its provenance comment. `src/point_vector.rs` gains a scoped
  `#![allow(clippy::manual_is_multiple_of)]` for the workspace lints; no code changed for a lint.
  When serai's crates became first-party (Part B), its tests' Ristretto came from shekyl-ed25519, whose
  scalar is curve25519-dalek's with `ONE` and `random` inherent, so the now-unused `Field` import left
  `src/tests/inner_product.rs` and `tests/arithmetic_circuit_proof.rs`.
- **2026-11-22, fork PR #10:** `LinComb::evaluate`'s row sum is statically dispatched (the same values
  in the same order).
- **2026-11-22, fork PR #9:** the prover proves only what it opened. Its inner-product prover takes no
  opening point; the inner-product witness check is an assertion; vector lengths hold in every build;
  the prover is formed from commitments made from their openings and checks every length and constraint
  in every build.
- **2026-11-21, fork PR #8:** the prover's multiexp selects in constant time (multiexp 0.5, upstream
  `497f60b`'s multiexp hunks).
- **2026-09-29, the fork's review of the cherry-picked audit fixes:** the empty inner-product witness is
  kept and the new checks are tested; a Pedersen commitment is isolated by its combined weight; a
  rejected Ed25519 test vector fails closed.
- **2026-08-18, upstream `31c26d9` (the fork's `77e9ede`):** zkSecurity's findings incorporated. Every
  Pedersen commitment is individually constrained, so the matrix is full rank (with some false
  negatives, as upstream notes).
- **Since vendoring:** the code is formatted with shekyl-core's rustfmt style rather than upstream's
  (whitespace only).

