# Generalized Bulletproofs Circuit Abstraction

A circuit abstraction around Generalized Bulletproofs (`shekyl-gbp`).

## Provenance

- **Origin.** monero-oxide's `crypto/fcmps/circuit-abstraction` (upstream: `monero-oxide/monero-oxide`),
  by Luke Parker, MIT (`LICENSE`, unchanged), published as
  `generalized-bulletproofs-circuit-abstraction`. Shekyl carried it as vendored code from its fork,
  `Shekyl-Foundation/monero-oxide`, last at fork commit `100473a166` (fork PR #13's merge).
- **First-party since 2026-12-04** (the first-party round, Rick's brief of that date). It lives at
  `rust/shekyl-gbp-circuit` as the workspace crate `shekyl-gbp-circuit`, under the workspace lints.
  Upstream changes are read and ported by review, as `rust/UPSTREAM_WATCH.toml` lists them; nothing
  syncs it automatically.
- Each source file starts with a provenance comment saying the same.

### The audit

**Veridise** audited the `fcmps` folder, this crate included, at commits `78754718` to `6dc3332b` of
`kayabaNerve/fcmp-plus-plus` (April to May 2025; report of 2025-06-03): <https://veridise.com/audits-archive/company/monero-research-lab/magic-grants-monero-fcmp-2025-06-03>. The non-interactive
gadgets were formally verified with Picus through Veridise's translation layer from this circuit
abstraction: <https://github.com/Veridise/fcmp-plus-plus/tree/picus/crypto/fcmps/circuit-abstraction>.

### Every change since the audited commit

Since `6dc3332b`, newest first. `kayabaNerve/fcmp-plus-plus` has no later commit to this crate; the
rest are monero-oxide's (upstream) and the fork's:

- **2026-12-04, first-party:** the package is `shekyl-gbp-circuit`, and its two imports of the proof
  system name that crate's new library, `shekyl_gbp` (was `generalized_bulletproofs`). Each file gains
  its provenance comment. The workspace lints needed no allow and no code change.
- **2026-11-22, fork PR #9 (`6d5f854`):** the circuit has a role (proving or verifying), and the prover
  proves only what it opened.
- **2026-11-21, fork PR #8 (`68d12b9`):** MSRV 1.81 declared, as the proof system's.
- **2026-04-04, upstream:** `3e37924` (nightly clippy), `9a22942` (`doc_auto_cfg` to `doc_cfg`),
  `1ac294e` (the `WCG` update to a `BTreeMap`), `b4bb6c0` (MSRVs).
- **2025-08-26, upstream `883f0cd`:** the proof system re-checked-out at `636c4b7d80`, with this
  crate's `src/lib.rs` following it.
- **2025-08-20, upstream:** `bdc1e87` (the FCMP++ crates merged into monero-oxide), `1956ae8` (MSRV
  corrections).
- **Since vendoring:** the code is formatted with shekyl-core's rustfmt style rather than upstream's
  (whitespace only).

