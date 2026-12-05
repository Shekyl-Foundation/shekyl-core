# The first-party round: the vendored crypto leaves the vendored set

**Status:** OPEN for two decisions (below); the round's work is done. Opened 2026-11-29 by Rick's
brief (the reorder); `helioselene` went first, the other five crates followed on 2026-12-04 (Rick's
brief of that date). Nothing in shekyl-core is vendored now.

## Why

The FCMP++ crypto under `rust/shekyl-oxide/crypto/` was vendored from Shekyl's monero-oxide fork and
held byte-identical to it. Shekyl already diverged from upstream in it: the fork kept the divisor
calculator upstream removed, and `fcmps` was Shekyl's PL-D3 fork. Fixes of ours landed in it, starting
with CA-2's (`CRYPTO_AUDIT.md` §2). Code Shekyl owns is first-party, read against upstream and ported
by review, not mirrored.

## Done

- **`helioselene` → `shekyl-helioselene`** (2026-11-29). It went ahead of the rest because CA-2's fix
  lands in its field, and set the template.
- **The value barrier's home:** `shekyl-ct-barrier` is first-party in shekyl-core and canonical here.
  Another repository carries a hash-checked copy, checked against its `COPY_MANIFEST`.
- **The other five** (2026-12-04), in dependency order: `generalized-bulletproofs` → `shekyl-gbp`,
  `circuit-abstraction` → `shekyl-gbp-circuit`, `ec-gadgets` → `shekyl-ec-gadgets`, `divisors` →
  `shekyl-ec-divisors`, `fcmps` → `shekyl-fcmp-membership`. Each a workspace member under the workspace
  lints, with its provenance and audits in its README.
- **The upstream watch** replaces the content manifest and the fork-tip canary:
  `rust/UPSTREAM_WATCH.toml` and a weekly run that lists every upstream commit to read
  (`docs/SHEKYL_OXIDE_VENDORING.md`).
- **Licence notices** stay as each crate's MIT `LICENSE`; the repository `LICENSE` names the crates
  where they now live. **The Veridise provenance labels** stay on the code they label
  (`shekyl-helioselene`'s `src/field/verified/`), with each change since logged in the README.

## Open, for Rick

- **The fork repository's fate** (`Shekyl-Foundation/monero-oxide`): no gate reads it, and it is not
  this code's upstream. It stays as it is until Rick rules.
- **CA-1's crypto-bigint 0.5 plan** (`CRYPTO_AUDIT.md` §1): whether a fiat-crypto `Field25519` beside
  the first-party crates removes crypto-bigint 0.5 entirely. The inventory of every crate using it, and
  what each step would cost, is in `CRYPTO_AUDIT.md` under CA-1.
