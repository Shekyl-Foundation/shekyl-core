# Helioselene

An Implementation of Helios and Selene, a curve cycle towering Ed25519.
Please refer to <https://gist.github.com/tevador/4524c2092178df08996487d4e272b096>
for documentation of these curves, and our
[`audits/` folder](
  https://github.com/monero-oxide/monero-oxide/tree/fcmp++/audits
).

### Lifetime of Secrets

If a secret (such as a private key) is represented as a scalar, it SHOULD be
handled with care in order to not leave copies littered around the program's
memory. The
`shekyl_helioselene::{Field25519, HelioseleneField, HeliosPoint, SelenePoint}` types
support [`zeroize::Zeroize`], allowing callers to explicitly zero them out in
memory.

This library, internally, solely uses the stack for all variables _except_ when
performing IO operations. This means the lifetimes for all variables SHOULD be
limited to however long they're in use for, with the unfortunate
acknowledgement the compiler MAY not immediately clean up stack frames. This is
considered out of scope to `shekyl-helioselene`, where the caller MAY make an effort
to handle this via [`zeroize::zeroize_stack`]. The handling of any variables
which cross an IO boundary are considered entirely out of scope to
`shekyl-helioselene`.

`shekyl-helioselene` MAY selectively zero out some intermediate variables at its
discretion, yet makes no guarantees to do so, and will not consider the lack of
inherent zeroization as a security issue.

### Bespoke Field Implementation

The Helios, Selene curves use the `2**255-19` finite field used by Ed25519,
along with a finite field over the prime
`0x7ffffffffffffffffffffffffffffffff735481d1969f317f9850b68df11df53`. The
mutual field, over `2**255-19`, has its implementation provided by
`shekyl-ed25519` (serai's `dalek-ff-group`). The bespoke field has its implementation within this crate.

The implementation is technically premised on `crypto-bigint` yet implements
most arithmetic itself for performance reasons, such as the modular reduction
premised on how the modulus is a Crandall prime. Some functions within the
implementation of this field, as of commit
`27b1c7f2918444560c7383e7a5fbddb481dbf2d2`,
[were formally verified by Veridise](
  https://github.com/VeridiseAuditing/helioselene-dafny-proofs
). While their scope did include the formal verification of the library as a
whole, only the implementation of some functions was completed within the time
constraints. The exact functions used to implement the field which were marked
as formally verified have been isolated in the `src/field/verified` folder.
Note the caveat that a translation into Dafny was formally verified, not the
literal Rust as written.

The original formal verification noted a flaw in the implementation, which was
fixed with commit `00bafcf08e9f0bbe334e68b6d89ddbaccc292c6c`.

## Provenance

- **Origin.** monero-oxide's `crypto/helioselene` (upstream: `monero-oxide/monero-oxide`), by Luke
  Parker, MIT (`LICENSE`, unchanged). Shekyl carried it as vendored code from its fork,
  `Shekyl-Foundation/monero-oxide`, last at fork commit `100473a166` (fork PR #13's merge).
- **First-party since 2026-11-29**, the first crate of the first-party round (Rick's brief of that
  date). It lives at `rust/shekyl-helioselene` as the workspace crate `shekyl-helioselene`, under the
  workspace lints. Upstream helioselene changes are read and ported by review, as for `fcmps`; nothing
  syncs it automatically. The fork's copy of helioselene is not this crate's upstream any more.
- **Where it already diverged from upstream:** the Shekyl fork keeps the evaluation-form divisor
  calculator upstream removed, and helioselene's point code is the fork's (see
  `docs/SHEKYL_OXIDE_VENDORING.md`).
- Each source file starts with a provenance comment saying the same.

### `src/field/verified/`: the Veridise-assessed code

`src/field/verified/` is the code Veridise formally verified, as its module documentation says:
<https://github.com/VeridiseAuditing/helioselene-dafny-proofs>. Every change to this directory since
that assessment is recorded here, newest first:

- **2026-11-30: CA-2's fix** (`CRYPTO_AUDIT.md` §2). Nine 0-or-all-ones masks pass through `opaque`,
  the identity on a `Limb` through `shekyl-ct-barrier`'s value barrier: `red256`'s `high_bit`;
  `red512`'s 384th- and 256th-bit carries; `red1`'s `borrow`; `Sub`'s `underflowed`; `invert`'s
  `a_is_odd`, `a_lt_b`, `u_sub_v_neg` and `result_is_odd`. Every value is the one the verified code
  computes: a 1,000,000-iteration equivalence against the field before the change is bit-identical.
  The module documentation lists the same.
- **2026-11-30:** doc comments wrap their URLs as rustdoc links (`<https://...>`). No code change. The workspace rustdoc gate denies a bare URL, and the crate is a member now.
- **2026-11-29:** a provenance comment at the top of each file. No code change.
- **Since vendoring:** the code is formatted with shekyl-core's rustfmt style rather than upstream's
  (whitespace only).
