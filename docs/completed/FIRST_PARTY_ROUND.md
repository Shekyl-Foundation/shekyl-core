# The first-party round: the vendored crypto leaves the vendored set

**Status:** CLOSED-as-record, archived to `docs/completed/` 2026-12-11; its last decision, the fork
repository's fate, was ruled 2026-12-07 (below). Opened 2026-11-29 by Rick's brief (the reorder);
`helioselene` went first, the other five crates followed on 2026-12-04, serai's nine crypto crates the
same day (Rick's brief of that date, Part B), and CA-1's removal of crypto-bigint 0.5 with them
(Part C). Nothing in shekyl-core is vendored now.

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
- **serai's nine crypto crates** (2026-12-04, Part B), from their crates.io releases: `modular-frost` →
  `shekyl-frost`, `schnorr-signatures` → `shekyl-schnorr`, `dkg`, `dkg-dealer`, `dkg-recovery` →
  `shekyl-dkg`, `shekyl-dkg-dealer`, `shekyl-dkg-recovery`, `multiexp` → `shekyl-multiexp`,
  `dalek-ff-group` 0.5.0 → `shekyl-ed25519`, `ciphersuite` → `shekyl-ciphersuite`,
  `flexible-transcript` → `shekyl-transcript`. `dalek-ff-group` 0.4.6 left the graph: `shekyl-ed25519`
  defines the Ed25519 and Ristretto suites. `std-shims` and `ff-group-tests` stay on crates.io.
- **The upstream watch** replaces the content manifest and the fork-tip canary:
  `rust/UPSTREAM_WATCH.toml` and a weekly run that lists every commit to read, from monero-oxide and
  from serai, and every unread crates.io release of the two serai crates no serai commit is
  established for (`docs/SHEKYL_OXIDE_VENDORING.md`).
- **Licence notices** stay as each crate's MIT `LICENSE`; the repository `LICENSE` names the crates
  where they now live. **The Veridise provenance labels** stay on the code they label
  (`shekyl-helioselene`'s `src/field/verified/`), with each change since logged in the README.

## Decided

- **The fork repository's fate** (`Shekyl-Foundation/monero-oxide`), ruled by Rick 2026-12-07:
  archived. No gate read it, and it is not this code's upstream. Its last change (fork PR 17, merged
  2026-12-07 as `e5373697b4`) is a README saying it is archived and that the crates live in
  shekyl-core; the repository was archived read-only the same day.

- **CA-1's crypto-bigint 0.5** (`CRYPTO_AUDIT.md` §1): removed (#1632), by Rick's brief of
  2026-12-04, Part C: `Field25519` on fiat-crypto's arithmetic, a first-party limb module for
  `shekyl-helioselene`, the public constants on the new field types, and `shekyl-ciphersuite` trimmed
  to its trait (`shekyl-ed25519` defines the Ed25519 and Ristretto suites). The removal record is `CRYPTO_AUDIT.md` §1.1.
