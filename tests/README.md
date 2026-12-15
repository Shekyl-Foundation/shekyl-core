# tests/

The Rust workspace holds the unit, integration, property and known-answer
tests: run them from `rust/` with
`cargo test --workspace --exclude shekyl-randomx-differential` (see
`CLAUDE.md`, "Build & test"). This directory holds what is not a cargo
test:

- `build-target-refusal/` — `run.sh` asserts that the depends system
  refuses the Android host triples and classifies a Linux triple as Linux.
- `field-equivalence/` — Field25519 and HelioseleneField against the same
  fields before crypto-bigint 0.5's removal, 1,000,000 random inputs per
  operation plus every edge value; its own workspace and lockfile (see its
  `README.md`).
- `stressnet/` — the sustained-load testnet's configuration, load
  generator and monitor (see its `README.md`).
