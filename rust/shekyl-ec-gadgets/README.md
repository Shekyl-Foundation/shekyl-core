# Generalized Bulletproofs EC Gadgets

Gadgets for working with an embedded elliptic curve in a Generalized Bulletproofs circuit
(`shekyl-gbp-circuit`).

## Why the added point is not constrained again

Shekyl's reading (2026-12-11), not part of the Veridise audit below.

`incomplete_add_fixed(a, b, c)` (FCMP++'s `incomplete_add_pub`, in `shekyl-fcmp-membership`'s
`src/gadgets/mod.rs`) constrains `c = a + b` for a public point `a` and does not constrain `c` on the
curve itself. It need not, for two reasons:

- **The type.** `c` is an `OnCurve`, whose fields are private to this crate. Only `on_curve` makes one,
  by constraining `y² = x³ + A·x + B` (`CurveSpec`'s `a` and `b`); `discrete_log` returns the point it
  passed through `on_curve`, and `incomplete_add_fixed` returns the `c` it was given. Every `OnCurve` a
  caller holds has been constrained on the curve.
- **The constraints.** With `b.x ≠ a.x` enforced, `slope·(b.x − a.x) = b.y − a.y` puts `b` on the
  line through `a` of that slope. On such a curve the three x-coordinates where a line meets it sum to
  `slope²`, so `slope² = a.x + b.x + c.x` makes `c.x` the third, and `slope·(c.x − a.x) = −c.y − a.y`
  makes `c` that point reflected: `a + b`, on the curve whenever `a` and `b` are.

Reopen if `OnCurve` gains a constructor that does not constrain its point, if its fields become
visible outside this crate, or if `CurveSpec` describes a curve other than a short Weierstrass one.

## Provenance

- **Origin.** monero-oxide's `crypto/fcmps/ec-gadgets` (upstream: `monero-oxide/monero-oxide`), by Luke
  Parker, MIT (`LICENSE`, unchanged), published as `generalized-bulletproofs-ec-gadgets`. Shekyl carried
  it as vendored code from its fork, `Shekyl-Foundation/monero-oxide`, last at fork commit `100473a166`
  (fork PR #13's merge).
- **First-party since 2026-12-04** (the first-party round, Rick's brief of that date). It lives at
  `rust/shekyl-ec-gadgets` as the workspace crate `shekyl-ec-gadgets`, under the workspace lints.
  Upstream changes are read and ported by review, as `rust/UPSTREAM_WATCH.toml` lists them; nothing
  syncs it automatically.
- Each source file starts with a provenance comment saying the same.
- Before this round the README's title and summary were the circuit abstraction's, copied; they now
  name this crate.

### The audit

**Veridise** audited the `fcmps` folder, this crate included, at commits `78754718` to `6dc3332b` of
`kayabaNerve/fcmp-plus-plus` (April to May 2025; report of 2025-06-03): <https://veridise.com/audits-archive/company/monero-research-lab/magic-grants-monero-fcmp-2025-06-03>. The interactive
gadgets (the discrete-logarithm proofs over divisors, `src/dlog.rs`) had security proofs written;
see the audit and the divisor papers it cites.

### Every change since the audited commit

Since `6dc3332b`, newest first:

- **2026-12-04, upstream `676a83a` (their #208), ported:** the discrete-logarithm gadget's
  fixed-size arrays live behind a `Box`: `GeneratorTable`, `Divisor`'s `yx` and `x_from_power_of_2`,
  `PointWithDlog`'s `dlog`, `ChallengePoint`'s three arrays and `ChallengedGenerator`, all in the
  audited `src/dlog.rs`. Types only: every value, and every operation on it, is unchanged, and the
  values moved are public (variable indices, challenges, generator tables). Upstream measured peak
  stack falling from about 497 KB to about 33 KB in a release build. The pinned proof is unchanged.
- **2026-12-04, first-party:** the package is `shekyl-ec-gadgets`, and its two glob imports of the
  circuit abstraction name that crate's new library, `shekyl_gbp_circuit` (was
  `generalized_bulletproofs_circuit_abstraction`). Each file gains its provenance comment. The
  workspace lints needed no allow and no code change.
- **2026-11-22, fork PR #9 (`6d5f854`):** the circuit has a role (proving or verifying).
- **2026-11-21, fork PR #8 (`68d12b9`):** MSRV 1.81 declared, as the proof system's.
- **2026-04-04, upstream:** `3e37924` (nightly clippy), `9a22942` (`doc_auto_cfg` to `doc_cfg`),
  `b4bb6c0` (MSRVs).
- **2025-08-28, upstream `a6f8797`:** the implementation of `DiscreteLogParameters` for
  `DiscreteLogParameter` alone is removed.
- **2025-08-20, upstream:** `bdc1e87` (the FCMP++ crates merged into monero-oxide), `1956ae8` (MSRV
  corrections).
- **2025-05-22, `kayabaNerve/fcmp-plus-plus`:** the responses to Veridise's findings V-FCMP-VUL-001
  (`0898182c`) and V-FCMP-VUL-002 (`cebfb4bd`), both in `src/dlog.rs`.
- **Since vendoring:** the code is formatted with shekyl-core's rustfmt style rather than upstream's
  (whitespace only).

