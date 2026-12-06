# field-equivalence

Field25519 (`shekyl-ed25519`) and HelioseleneField (`shekyl-helioselene`) after crypto-bigint
0.5's removal, held to the same fields before it. Every operation must give the same bytes on
both sides, on 1,000,000 random inputs per operation and on every edge value. Helios and Selene
are compared too, because they are built on the two fields: decompression of any 32 bytes, sums,
doublings and negation on 1,000,000 inputs, and scalar multiplication on 100,000.

```sh
cd tests/field-equivalence && cargo test --release
```

## The two sides

- **The oracle** is the code being replaced, pinned exactly in `Cargo.toml`:
  - dalek-ff-group 0.5.0 from crates.io. `shekyl-ed25519` is that crate moved first-party with
    no code change (#1631).
  - `shekyl-helioselene` at dev `a77fbb4af8`, the last commit before the removal.
- **The code under test** is this tree's two crates, by path.

A value is compared by its canonical encoding (`to_repr`, `to_bytes`), never by its internal
representation, because the internal representation is what changed.

## What it compares

For each field:

- **Constants:** every constant, and `MODULUS`, `NUM_BITS`, `CAPACITY`, `S` and `char_le_bits`.
  The new side's constants are also checked against what they claim to be.
- **Decoding:**
  - `from_repr` on any 32 bytes, so the two sides must refuse the same non-canonical encodings;
  - `from_uniform_bytes` and `wide_reduce` on any 64 bytes;
  - `From<u8/u16/u32/u64>`, and `From<u128>` for Field25519;
  - `random`, which must also take the same number of bytes from the RNG.
- **Arithmetic:**
  - add, sub, mul and the assign forms;
  - neg, double, square, cube, invert, sqrt, `sqrt_ratio`;
  - the inherent `pow` and ff's `pow` and `pow_vartime`;
  - `Sum` and `Product`.
- **Predicates:**
  - `is_zero`, `is_odd`, `is_even`, `to_le_bits`;
  - `ct_eq` and `==`;
  - `conditional_select`, `conditional_assign` and `conditional_swap`.
- **Computed values:** every predicate, comparison and select, applied to the results of
  operations rather than to decoded values. This matters because a representation with redundant
  forms (51-bit limbs can hold `p` itself, and `a − a` and `−0` in more than one way) is wrong
  only where a predicate reads limbs rather than the value. These rows:
  - compare values that reach the same number by different routes, such as `(a + b) − b`
    against `a` and `a − a` against zero;
  - feed results back in as operands, through invert, sqrt, pow and `sqrt_ratio`.
- **Field25519 only:** `from_u256`, which reduces any 256-bit integer and is what hash-to-point
  reads, and `sqrt_ratio_i`.

The edge values are those `edges32` and `edges64` name:

- 0 to 24, `p − 24` to `p + 24`, and `p`'s halves;
- every power of two, with its neighbours at ±1 and ±19;
- `p`'s top limbs, with the limbs below them all ones and all zeros;
- `2^256 − 1`, and `p²` with its neighbours.

The unary rows run on every canonical edge value. The binary rows run on every pair of them, which
covers −0, `a − a`, `(p − 1) + 1` and `x · 0`, both as encodings and, through the computed-value
rows, as the values the operations produce. One random input in eight is also drawn from the edge
values.

## Proving it can fail

A comparison that never failed proves nothing. With a constant deliberately wrong on the new side,
the run must fail:

- In Field25519, `SQRT_M1` wrong. Only `sqrt`, `sqrt_ratio` and `sqrt_ratio_i` read it, so
  this checks that the arithmetic rows, and not only the constant rows, see a wrong constant.
- In HelioseleneField, one of the reduction's constants.
- Once Field25519 runs on 51-bit limbs, an equality that reads the limbs and not the value. Only
  the computed-value rows can see that.

The run that proved this is recorded in the PR that added this harness.

## Why its own workspace

The oracle is crypto-bigint 0.5. The removal leaves it in no workspace or fuzz lock. This
lockfile is the one named place it stays, as the reference the removed code is held to. Nothing
here ships, and no CI job runs it: it runs on a build VM when either field's arithmetic changes.
