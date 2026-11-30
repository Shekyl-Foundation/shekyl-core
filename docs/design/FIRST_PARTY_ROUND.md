# The first-party round: the vendored crypto leaves the vendored set

**Status:** OPEN — opened 2026-11-29 by Rick's brief (the reorder). `helioselene` went first, as
`shekyl-helioselene`. The rest of the round's scope comes to Rick as its own round.

## Why

The FCMP++ crypto under `rust/shekyl-oxide/crypto/` is vendored from Shekyl's monero-oxide fork and held
byte-identical to it (`docs/SHEKYL_OXIDE_VENDORING.md`). Shekyl already diverges from upstream in it:
the fork keeps the divisor calculator upstream removed, and `fcmps` is Shekyl's PL-D3 fork. Fixes of
ours now land in it, starting with CA-2's (`CRYPTO_AUDIT.md` §2). Code Shekyl owns is first-party,
read against upstream and ported by review, not mirrored.

## Done

- **`helioselene` → `shekyl-helioselene`** (2026-11-29). It went ahead of the rest because CA-2's fix
  lands in its field. The template it set (move, rename and edit as separate commits; workspace lints
  with scoped allows only, never an edit to audited code; provenance stamped; minimal lockfile
  changes) is in `docs/SHEKYL_OXIDE_VENDORING.md`, "Leaving the vendored set".
- **The value barrier's home:** `shekyl-ct-barrier` is first-party in shekyl-core and canonical here.
  Another repository carries a hash-checked copy, checked against its `COPY_MANIFEST`.

## Open, for Rick's round

- **The remaining crates:** `divisors`, `generalized-bulletproofs`, `fcmps`, `fcmps/ec-gadgets`,
  `fcmps/circuit-abstraction`.
- Their crate names.
- **What replaces the content manifest and the fork-tip canary:** an upstream watch, which reads
  every upstream change and ports it by review.
- The fork repository's fate.
- Licence notices.
- The Veridise provenance labels.
- **CA-1's crypto-bigint 0.5 plan** (`CRYPTO_AUDIT.md` §1): whether a fiat-crypto `Field25519`
  beside a first-party helioselene removes crypto-bigint 0.5 entirely. It does only if ciphersuite
  0.4.2 and modular-frost 0.11.1 stop pulling dalek-ff-group too.
