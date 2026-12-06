# Elliptic Curve Divisors

An implementation of a representation for and construction of elliptic curve
divisors, intended for Eagen's [EC IP work](https://eprint.iacr.org/2022/596).

An initial version of this library was written by kayabaNerve, before the
Monero project hosted a
[contest](https://getmonero.org/2025/04/05/fcmp++-contest.html) for optimized
versions of the library. [fabrizio-m](https://github.com/fabrizio-m) submitted
a much faster library, which is the basis of the current library today.

Potential future improvements, as noted by fabrizio-m, may be found
[here](https://github.com/fabrizio-m/fcmp-competition/blob/notes/ec-divisors-contest/ec-divisors-contest-src/notes.md).

## Provenance

- **Origin.** monero-oxide's `crypto/divisors` (upstream: `monero-oxide/monero-oxide`), by Luke Parker
  on fabrizio-m's contest library, MIT (`LICENSE`, unchanged), published as `ec-divisors`. Shekyl
  carried it as vendored code from its fork, `Shekyl-Foundation/monero-oxide`, last at fork commit
  `100473a166` (fork PR #13's merge).
- **First-party since 2026-12-04** (the first-party round, Rick's brief of that date). It lives at
  `rust/shekyl-ec-divisors` as the workspace crate `shekyl-ec-divisors`, under the workspace lints.
  Upstream changes are read and ported by review, as `rust/UPSTREAM_WATCH.toml` lists them; nothing
  syncs it automatically.
- Each source file starts with a provenance comment saying the same.

### Never audited

Upstream's audit record says so: "This library has not undergone any audits at this time"
(`audits/divisors/README.md` at the fork's `100473a166`). The divisor technique the circuit relies on
has security proofs and reviews (Veridise, Cypher Stack, zkSecurity's notes); this library, which builds
the prover's witness, does not. The prover alone uses it. A wrong divisor yields an unusable or
invalid proof, which the verifier, computing no divisor, rejects. Its constant-time branch review is
the shipped-binary gate's `divisors` subject (`scripts/ci/ct-branch-gate/allowlist-divisors.tsv`).

### Where it diverges from upstream

Upstream (commit `3383652`) removed the evaluation-form (Barycentric) divisor calculator, because its
division by `(x - x1)(x - x2)` is undefined where an evaluation point is a curve point's x coordinate,
and constructs divisors over `Poly`'s arithmetic instead. This crate keeps the calculator and fixes the
defect at its cause:

- **Off-curve evaluation points.** For each curve, the points are the smallest non-negative integers x
  for which x³ + ax + b has no square root (zero has one). No curve point has such an x, so every
  division is defined, for every set of points. They are derived once from the curve's `a` and `b`,
  and the interpolator is typed by its curve.
- **One source for the degree bound.** A divisor of n points has deg A ≤ ⌊n/2⌋ and deg B ≤ ⌈n/2⌉ − 2.
  `DegreeBounds::for_points` alone sizes the interpolator (⌊n/2⌋ + 1 points), refuses more points
  than it holds before any work, and trims the divisor, refusing a non-zero coefficient past the bound
  in every build.
- **A refusal names its cause:** `DivisorError`, whose `DegreeBoundExceeded` is a fault (no divisor
  has such a coefficient), apart from bad input and from a zero `x` coefficient.

Upstream's `Poly` construction stays as the reference the tests compare the calculator against, on
Helios, Selene and Ed25519; its multiply and divide are on no production path.

**Upstream commits not taken:**

| Upstream commit | What it does | Why it is not taken |
|---|---|---|
| `3383652` | Removes the evaluation-form calculator; divisors are built over `Poly`'s arithmetic. | A spend proves 3.7 to 6.4 times slower (a same-host comparison on a Raspberry Pi 4). The defect is fixed at its cause instead, as above. |
| `33c42e2` | Reworks the interpolation weights for evaluation points 0, 1, 2, … | Superseded: the off-curve points need the general Barycentric weights. |

**Reopening criterion.** If upstream ships a divisor calculator that is complete and proves within noise
of this one on the floor device, review taking upstream's in place of this one, to end the divergence.
Upstream PR 218 (open since 2026-12-02) proposes the same off-curve domain; the upstream watch lists it
when it lands.

### Every change since it was vendored

The library was never audited, so this log runs from Shekyl's first change to it. Newest first:

- **2026-12-05, no `unsafe`:** `prepend_zeroes` (`poly/mul.rs`) and `append_zeroes` (`poly/div_rem.rs`)
  built their padded buffer as uninitialised memory and asserted it initialised (`assume_init`). Both
  now call one safe `pad_with_zeroes` (`poly/mod.rs`), which allocates the buffer zero-filled at its
  final length before copying the coefficients in, so nothing reallocates once it holds them, and
  still zeroizes the old buffer. The crate root denies `unsafe_code` with no allow left in the crate.
  The results are the same; the machine code of these two paths changes.
- **2026-12-04, crypto-bigint 0.5's removal (`CA-1`):** the `ed25519` feature no longer pulls
  crypto-bigint. Wei25519's `a` and `b` are built with `FieldElement::from_be_hex`, and the map's
  constants (`D`, `Y_TO_X_MAP_CONST`, `C_SQUARE`, `C`) are literals of the field in place of
  `DynResidue` const evaluation. A test recomputes each from its definition; the values are unchanged.
- **2026-12-04, first-party:** the package is `shekyl-ec-divisors`. Each file gains its provenance
  comment. The workspace lints needed no allow and no code change. `Poly`'s `Rem::rem` documents its
  own contract instead of linking the crate-private `div_rem`, which rustdoc refuses.
- **2026-11-29, fork PR #13 (`b156dae`, `d1bac42`):** one source for the degree bound, and the typed
  `DivisorError`.
- **2026-11-28, fork PR #12 (`240e96e`, `19d86fd`, `dcde0df`, `40d26b8`):** the calculator kept (upstream
  `3383652` and `33c42e2` undone) and evaluated at points off the curve; the interpolator's degree
  derived from the merge and cached once, behind `std-shims`' `LazyLock`.
- **2026-11-26, upstream, taken in fork PR #12:** `46135ae` (the fork's `fa72cc3`: `Poly` rewritten over
  zeroizing storage, `Option` constructors) and `545b655` (the fork's `0a95e1e`: `std-shims` out, which
  `40d26b8` later restores for the `LazyLock`).
- **2026-09-29, the fork:** a rejected Ed25519 test vector fails closed (`dfd0cee`); the fork's fmt and
  clippy gates (`504ee50`).
- **2026-06-24, the fork (`2753111`):** `Divisor::div` and the Barycentric `interpolate` hardened.
- **Since vendoring:** the code is formatted with shekyl-core's rustfmt style rather than upstream's
  (whitespace only).

