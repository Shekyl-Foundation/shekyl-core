#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Assert that test-only Cargo features are enabled on dev-dependency edges only,
and that consumer-owned Cargo features die with their one consumer.

# Why this gate exists

A `#[cfg(test)]` item is unreachable outside its own crate's test build — the
compiler enforces that, with no help from us. When code moves across a crate
boundary, a test-only escape hatch that used to be `cfg(test)`-private has to
become `pub` behind a feature, because `cfg(test)` does not cross a crate wall.
That trade is sound only while the feature stays on dev-dependency edges:

  * `resolver = "2"` (pinned in `rust/Cargo.toml`) unifies a dev-dependency's
    features only when dev-dependency targets are actually being built, and
  * the release path never builds test targets (`cargo xtask` invokes cargo
    with `rust/xtask/matrix.toml`'s arguments, no `--all-targets` / `--tests`;
    check_rt_p4_standing.py holds every argument),

so a shipped binary cannot contain the arm. One normal-dependency edge enabling
the feature dissolves both of those, silently: the code still compiles, the
tests still pass, and a forge for a security witness is now in the release
build. Nothing in the compiler notices. This gate is what notices.

# What it asserts

For every `(package, feature)` in `TEST_ONLY`, over `cargo metadata`:

  1. **Negative limb (edges)** — no dependency edge of `kind` `normal` or
     `build` enables the feature. This is the property the gate is for.
  2. **Negative limb (owner)** — the owning crate's `default` feature, and
     every other feature it declares, do not enable it. A consumer-edge-only
     check is vacuous against `default = ["unpinned-tor-for-tests"]`: no
     consumer names the feature, every consumer still compiles it in.
  3. **Positive limb** — the feature exists in the owning package's feature
     map, *and* at least one dev-kind edge enables it. Without this, renaming
     or deleting the feature makes limbs 1–2 pass vacuously: a gate that cannot
     fail is worse than no gate, because it reports a property nobody holds
     (rule 47 — a gate asserts its own subject exists).

# The second limb — consumer-owned features (`CONSUMER_OWNED`)

A different class with the same file as its subject. Some code exists for
exactly one consumer and must not outlive it — the canonical case is a
function one bench needs and nothing else ever should (`shekyl-noise`'s
`rekey-timing`, enabled by `shekyl-p2p-transport` alone so its C5 bench can
time one rekey). Putting such code behind a
cfg feature that the consumer alone enables makes its *expiry a consequence
of the event*: retire the consumer, delete the feature, and the code cannot
compile. What that construction still rests on is one link — someone
noticing that the feature is declared with no enabler left — and this limb
is that link, so the whole mechanism is structural rather than one
remembered grep (the escalation `compile_fail` → `cargo tree` and
holder-grep → rejection-test took).

For every `(owner, feature) → (enabler, why)` in `CONSUMER_OWNED`:

  1. **Subject** — the owner is a workspace member and declares the feature.
  2. **Self-expiry** — the named enabler is still a workspace member. If it is
     gone, the feature outlived its consumer: red, with the instruction to
     delete the feature, every `#[cfg(feature = ...)]` item under it, and the
     row, in one commit. This is `DEFERRED_DOCS`' self-expiry and the
     bijection allowlist's missing-item leg, in this file's vocabulary.
  3. **Sole enabler** — exactly the named crate enables it, on any edge kind
     (these are not test-only; the comparator is a normal consumer). A second
     enabler is red: that is a second crate quietly taking a dependency on
     code that dies with the first, which is the failure the class exists to
     prevent. No enabler is red: declared, unowned.
  4. **Owner-side** — the owner's `default` and other features do not enable
     it, for the same reason as the test-only limb.

Registering a row is what makes a feature consumer-owned; the feature and its
row land in the same commit. The live row is `shekyl-noise` / `rekey-timing`,
enabled only by `shekyl-p2p-transport`. The registry may be empty again when
that bench is gone. `--selftest` exercises the limb on synthetic metadata —
the four ways the construction rots, and the one shape it allows — so the
gate asserts its subject even with no live row (rule 47) rather than passing
vacuously.

# The third limb — every feature a governed crate declares is categorized

Both registries above are keyed by row, so a feature that is *never
registered* is outside them: declared in the store's manifest, enabled by two
crates, no row — the sole-enabler check never runs on it, because it is keyed
by the row. That is exactly the shape the consumer-owned class exists to
prevent, arriving through the door without the check on it. So for every
crate in `GOVERNED_OWNERS`, **every feature it declares must be in exactly one
of `TEST_ONLY`, `CONSUMER_OWNED` or `PERMANENT`; an uncategorized feature is
red** (`default` is exempt — it is the feature table's entry point, and what
it enables is checked by the other limbs). The pattern the tree already uses
three times — the bijection gate's `{table: reason}`, the census registry's
`census_rows!` (one status per enforced row), `RUST_ONLY_TABLES`: the
registry is exhaustive, not opt-in. Landed while
`shekyl-chain-store` declares no features at all, which is the one moment it
could be added for free.

# The fourth limb — the trigger for joining governance is detected, not remembered

`GOVERNED_OWNERS` is opt-in, and the rule for joining it — *a crate joins in
the commit that first declares a feature another crate enables* — is exactly
the condition `cargo metadata` already shows: crate X declares F, some other
member's dependency edge on X enables F, X is not governed. So the rule is a
limb, not a memory: **an ungoverned crate that meets the trigger is red**,
with the instruction to join and categorize. It fires only on crates that
actually cross a boundary; the sixty-odd that never will are untouched, which
was the whole objection to governing everything. Governing all crates and
*detecting the trigger* are different things, and the second is nearly free.

Fifteen crates already met the trigger when this limb was written
(2026-09-19, with feature forwarding counted; a crate's edge on itself
crosses no boundary and does not count), and categorizing their features is
not the S-TX pre-flight's scope, so they sit in
`MET_TRIGGER_UNGOVERNED_AT_REGISTRATION` — a dated, shrink-only list of the
DEFERRED_DOCS / bijection-allowlist shape that records each crate's **exact
hit set** (feature, consumer, edge kind). A new feature or a new enabler on a
listed crate is red (an owner-keyed exemption would have covered it
silently); a recorded hit that vanished is red until deleted; a crate that
has joined `GOVERNED_OWNERS` may not also be listed. Two of the entries are
findings rather than chores — a feature whose name says test-only, enabled
on a **normal** edge — and are hygiene (move the edge, or rule PERMANENT with
the reason) under the governance FOLLOWUPS row. A third,
`shekyl-crypto-pq/test-utils` reaching a normal edge through
`shekyl-p-serve`'s forwarding `test-signer`, left the list with `CF-1b`
(CHAIN_FORGE.md): the forward was never needed and is gone, and the crate is
governed, its `test-utils` and `seeded-rng` TEST_ONLY rows.

# The production-shape lint lane lives next door

A test-only feature is on in CI's workspace clippy (the dev edge that enables
it is one of the `--all-targets` it builds, and features unify) and off in
production, so the owner's production shape is never built by that step. An
import or helper that only the gated item uses is unused in production and
invisible (#990: `std::time::Duration` in `shekyl-p-host/src/signer.rs`).
`rust-audit-test.yml` carries a `--lib`-only clippy step over the TEST_ONLY
owners for exactly this, and its `-p` set has to equal this table.

That equality is not a limb of this file. This file reads `cargo metadata`;
the step is workflow YAML, and reading it wants PyYAML, which the rust-audit
container does not install. `check_production_lint_lane.py` grades the step
from the grep-gates job (the job that already has the parser) and imports
`TEST_ONLY` from here, so the owner set stays one registry and this file does
not grow a second instrument. Add a row here and a `-p` on that step in the
same commit.

# A limit this file does not close, named

The gate reads the manifest. It can see that a feature is declared, owned and
enabled; it cannot see whether anything is still *guarded* by it. Registry
row and feature intact, every `#[cfg(feature = "comparator-parity")]` item
deleted, and the row keeps asserting a construction that no longer exists —
and the next person to add an item under that cfg inherits an expiry they
did not choose. Detecting that needs a source scan, a different instrument
from `cargo metadata`, so it is not a fifth limb here. Whoever deletes the
last cfg'd item deletes the feature and the row with it; this sentence is
what tells them so.

Reads `cargo metadata`, not the manifest text: a `Cargo.toml` grep cannot see
inherited workspace dependencies, renamed edges (`package = "..."`), or
platform-specific tables, and would report clean on all three.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

# (owning crate, feature) → why it is test-only. Registering a row here is the
# declaration that the feature must never reach a shipped binary; adding the
# feature without a row leaves it ungated, so add both in the same commit.
TEST_ONLY: dict[tuple[str, str], str] = {
    ("shekyl-chain-store", "settlement-audit"): "Full-table scans for the CVP-D6 "
    "post-settlement audit in chain-ingest tests and the TEST_ONLY forge driver",
    ("shekyl-gbp", "tests"): "insecure test generators (`tests::insecure_test_generators`) "
    "for the crate's own tests and shekyl-fcmp-membership's (a dev edge). Generators whose "
    "discrete logarithms are known would forge any proof, so the feature never reaches a "
    "normal edge. Inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-ec-divisors", "testing"): "the curve-generic calculator tests "
    "(`testing::assert_calculator_on_curve` and the reference construction) that "
    "shekyl-helioselene runs on Helios and Selene (a dev edge). Inherited with the crate "
    "when it became first-party (2026-12-04)",
    ("shekyl-frost", "tests"): "FROST's test harness (`tests::key_gen`, `tests::sign`, the vectors) and the insecure "
    "trusted-dealer key generation it runs, for shekyl-fcmp's and shekyl-fcmp-proofs' "
    "multisig tests (dev edges). A dealer that knows every share is never a production key "
    "generation, so the feature never reaches a normal edge. Inherited with the crate when it "
    "became first-party (2026-12-04)",
    (
        "shekyl-processor-budget",
        "test-support",
    ): "testing::HeldElsewhere: a permit held on a thread of its own, for "
    "tests that hold one while the code under test asks. A thread holds at "
    "most one permit (OWNERSHIP_ROUND.md OW-R7), so a holder on its own "
    "thread is how a test fills the budget. Enabled from the dev edges of "
    "shekyl-hasher, shekyl-chain-ingest, shekyl-chain-sync-runtime and "
    "shekyl-node; a shipped build has no use for a thread that only holds",
    (
        "shekyl-os-account",
        "test-fixture",
    ): "where a test keeps a daemon's data directory: ~/.shekyl-test/<pid>-<name>, "
    "which passes the daemon's real ancestor check (Rick, 2026-11-23). Enabled "
    "from the dev edges of the crates whose tests start or lock a daemon",
    (
        "shekyl-logging",
        "audit",
    ): "shekyl_logging::audit: reads the source and manifests (`cargo "
    "metadata --no-deps --offline`) of each workspace crate and of the "
    "vendored path crates they depend on, to learn "
    "what a binary logs under, for the tests that hold "
    "the subsystem map and each binary's log-category keys to the code. A "
    "shipped binary has no source tree or cargo to read. Enabled from the "
    "daemon configuration's, the CLI's, the wallet RPC's and the tunnel's dev "
    "edges",
    (
        "shekyl-win-sec",
        "test-utils",
    ): "the probe helpers (SID readers, the label reader) and the scratch "
    "registry key (registry::ScratchKey) the service record's tests publish "
    "to (Rick, 2026-11-18). Enabled from shekyl-daemon-rpc's Windows dev "
    "edge and the WP-W1 probe lane's command line, never a normal edge",
    (
        "shekyl-rpc-transport",
        "test-override",
    ): "LocalTarget::test_override: a test node's own rendezvous directory "
    "and service directory in place of this account's and this platform's. "
    "Production names \"this computer\" by its network alone "
    "(LocalTarget::this_computer, DaemonTarget::ThisComputer), so no client "
    "can name a wrong directory or leave the service's out (Rick, "
    "2026-11-18). Enabled from the transport's own, the CLI's, the tunnel's, "
    "the engine's and the daemon's dev edges",
    (
        "shekyl-rpc-rendezvous",
        "test-override",
    ): "PresenceAt::StandIn: a marker file a test writes to say whether a "
    "service node runs, in place of the service's presence socket or the "
    "service control manager's state. Production asks this computer "
    "(presence_at, by network alone), so no build that ships can be told a "
    "service runs, or does not, by a file. Forwarded by shekyl-rpc-transport's "
    "TEST_ONLY test-override only (LocalTarget::test_override stands the "
    "service through it)",
    (
        "shekyl-curve-tree",
        "test-tamper",
    ): "LeafStore::test_tamper_clear_prune_disabled and "
    "CurveTreeClient::test_tamper_poison: the tampering fixtures behind "
    "shekyl-p-host's posture-loss KATs and the engine's in-place recovery "
    "tests (CURVE_TREE_CLIENT.md §11). The prune-disabled posture is one-way "
    "by ruling, so its clear path must not exist in shipped code; enabled "
    "from the p-host and engine-core dev edges only",
    (
        "shekyl-p-store",
        "test-tamper",
    ): "BodyStore::test_tamper_chunk: flips a bit of a sealed chunk, as a "
    "failing disk would, so the body-fill walk can serve a fault and see the "
    "reconcile it starts (WSS-Q17, 2026-11-20). A shipped store writes only "
    "chunks it sealed; enabled from the engine-core dev edge only",
    (
        "shekyl-curve-tree",
        "test-paths",
    ): "AssembledPaths::from_parts_unchecked: a batch of membership paths "
    "written from its parts with none of the assembler's checks (each "
    "path's branches fold to the batch's root; that root is the reference "
    "block's header root). Production gets paths only as the checked "
    "assembler's batch (R-25, R-26), so a path to a made-up tree must not "
    "be constructible in shipped code. "
    "Enabled from the engine-core and multisig dev edges only, for their "
    "placeholder and tampered paths",
    (
        "shekyl-wire",
        "test-fixtures",
    ): "BoundTx::whole and BoundTx::modify: a fixture's whole body bound to "
    "the identity it hashes to itself. Production constructs a BoundTx "
    "through SkeletonTx::bind alone (DRS_SB_BELOW_HORIZON.md SB-Q2), so the "
    "whole-body constructor is out of every production build. Enabled from "
    "the scanner's, the engine's and the ingest's dev edges for their unit "
    "tests; the lib-level fixture surfaces (shekyl-scanner/test-utils, "
    "shekyl-engine-core/test-helpers) bind through the production path "
    "(bench_fixtures::bound) and forward nothing",
    (
        "shekyl-tor-control-client",
        "unpinned-tor-for-tests",
    ): "forges VerifiedTorBinary, the SP-T0c hash-pin witness, for lifecycle "
    "tests that inject an arbitrary unpinned tor",
    (
        "shekyl-tor-supervisor",
        "unpinned-tor-for-tests",
    ): "PinSource::Unchecked: an instance launching a binary a test names, "
    "unchecked against the pin; it enables the client's forge",
    (
        "shekyl-mempool",
        "owner-test-seams",
    ): "Pool::plant and NodeDoor::plant hold an entry without the door, so "
    "shekyl-node's tests can show what the running node does with what its "
    "pool holds (a host's re-offer, the offline stem entry) without a "
    "transaction the chain would admit; owner::spawn_counting starts the "
    "production owner with its step-1 runs counted on the workers, and "
    "holdable there, so shekyl-chain-ingest's tests can hold that a "
    "concealed answer verifies what a fresh one does and that a held worker "
    "leaves the owner serving; FreshWork::for_tests lets shekyl-daemon-rpc's "
    "race suite script the pool's concealed answer (F41); AtTip::with_floors "
    "and CommittedBlock::listing let shekyl-chain-ingest's lookup tests "
    "reconcile at floors no regtest chain records and tell a pool of a block "
    "without the connector (POOL_OWNER_ROUND.md 5i). Enabled from those "
    "three crates' dev-dependency edges only; a shipped pool holds only what "
    "its door admitted, its proofs are not counted, its concealed answer "
    "exists only once its fresh path ran, it judges at the floors its chain "
    "recorded, and it is told of a block only by the connector that "
    "committed it",
    (
        "shekyl-chain-sync-runtime",
        "publish-for-test",
    ): "Running::publish_for_test asks the sync owner to publish a state. "
    "The owner task remains the only publisher; the node's tests use it "
    "while the seam is unbound, which is before the task accepts any "
    "other input. cfg(test) does not cross that crate boundary. Enabled "
    "from shekyl-node's dev-dependency edge only; a shipped owner "
    "publishes only what the model derives",
    (
        "shekyl-chain-rules",
        "harness",
    ): "exposes the negative-fixture harness (MockChain, MockSubstrate) as a "
    "library surface for the store's mock-vs-BatchView conformance test "
    "(E6 slice 2 F11); its own manifest says 'test-only in effect, never "
    "from a normal dependency' — this row is that sentence as a gate. Since "
    "E6 slice 5 the feature also enables an optional curve25519-dalek edge "
    "for one fixture function (fixture::point_at = k·G, the computed form of "
    "the pinned point table); this limb is what keeps that edge off every "
    "normal consumer — the crate's production surface only verifies, "
    "through shekyl-ct-balance, and never derives",
    (
        "shekyl-p-host",
        "test-signer",
    ): "arms shekyl-p-serve's ephemeral TestReceiptKeySigner as a PassKey, so a host "
    "under test can be bound with a key whose public half the test holds "
    "(and, since SH-2, exposes RefusingKey — the always-refusing PassKey the "
    "serving-task lifecycle tests bind in place of the persona's resident "
    "key). Enabled from shekyl-engine-core's [dev-dependencies] edge only; "
    "the production PassKey is the stake actor's ResidentReceiptKey, and "
    "scripts/ci/check_p_fetch_dep_cut.py asserts this feature is off in "
    "every production graph",
    (
        "shekyl-p-serve",
        "test-support",
    ): "test_support: binds the endpoint at a place of a test's own, an "
    "owner-only fixture directory under the account's home "
    "(shekyl-os-account's TEST_ONLY test-fixture, which it forwards), and "
    "connects to it as the host's Tor does (SERVE_TARGET_SOCKET.md section "
    "4.3). Production binds at the place the host derives from its session "
    "or socket directory. Enabled from the dev edges of the crates whose "
    "tests serve a shard; shekyl-p-loopback's library and the SP-T3 spike's "
    "harness bind through the production API",
    (
        "shekyl-chain-ingest",
        "harness",
    ): "exposes the scenario driver's emission-claim assembly "
    "(emission_assembly.rs, E6 slice 8 row 7 / Q3) for one consumer — "
    "shekyl-engine-core's byte-identity test, which holds the driver's "
    "assembly and the engine handler's to the same bytes for one shape. "
    "The feature enables the optional signing/encoding edges (tx-builder, "
    "crypto-pq, bulletproofs, curve-generators, dalek, zeroize) that the "
    "crate's [dev-dependencies] already carry for the rest of the driver. "
    "A driver that shipped would be a second producer (the crate's own "
    "docs); this row is what keeps it in tests",
    (
        "shekyl-archival-retention",
        "consensus-kat",
    ): "kat_forge on the emission verify's sealed witnesses (BackingVerified, "
    "AuthVerified): the assembly KAT exercises emission_vin_verify without "
    "building a membership-only proof. Enabled from this crate's own dev "
    "edge only; a production acceptance cannot mint the witness",
    (
        "shekyl-archival-retention",
        "seeded-rng",
    ): "sign_bundle_commitment_seeded: the witness signature over a bundle "
    "commitment with FN-DSA's nonce drawn from a caller's seed, so the chain "
    "forge's bundles come out the same every forging (CHAIN_FORGE.md §5.3, "
    "S8). Forwards shekyl-crypto-pq's seeded-rng. The production signer is "
    "sign_bundle_commitment, over the OS; enabled from shekyl-chain-forge's "
    "dev edge only",
    (
        "shekyl-bundle-producer",
        "seeded-rng",
    ): "WitnessRing::drawing and RingDraws: a ring whose witness keys, draw "
    "seeds and bundle signatures come from a caller's draws, not the OS. The "
    "chain forge's producer plan holds a produced bundle's bytes to its "
    "plan's seed with it (CHAIN_FORGE.md §4, the producer audit); every "
    "node's ring is WitnessRing::new's. Forwarded by shekyl-chain-ingest's "
    "TEST_ONLY forge, whose one enabler is shekyl-chain-forge's dev edge",
    (
        "shekyl-chain-ingest",
        "forge",
    ): "the scenario driver for the chain forge "
    "(CHAIN_FORGE.md §5.3, seam T5). The modules the executor names are "
    "public (scenario, scenario_shard, scenario_archival, chain_drive, "
    "admitted_draws, archival_driver, emission_assembly); test_support stays "
    "crate-private. Over optional edges to the harness crates and the "
    "seeded entry points (it forwards `harness` and the TEST_ONLY "
    "`seeded-rng` of shekyl-harness-spender, shekyl-tx-builder and "
    "shekyl-crypto-pq). Enabled from shekyl-chain-forge's dev edge alone, "
    "whose example and integration test are the forge; a driver in a "
    "shipped build would be a second producer",
    (
        "shekyl-chain-ingest",
        "forged-snapshot",
    ): "a hosted forged chain's snapshot at a named event "
    "(forged_snapshot.rs, CHAIN_FORGE.md §8): the cache key, the pinned "
    "digest and the rules one event's snapshot is built, found and opened "
    "under. The public surface "
    "is this crate's own types; the forge document stays private, and "
    "snapshot stays crate-private, over an optional edge to "
    "shekyl-chain-forge's pin. Enabled from shekyl-engine-core's dev edge, "
    "whose body-fill walks open the snapshot as a daemon's chain store "
    "before the daemon starts, from shekyl-chain-forge's dev edge, whose "
    "executor resumes a forging from its chain's checkpoint (CF-7), and "
    "from the emission-claim and PB-D1 bench rows' required-features. A "
    "shipped build opens no forged chain",
    (
        "shekyl-p2p-session",
        "harness",
    ): "the in-memory peer and the scripted frames (Loopback, Wire, the "
    "1001/1002/2002 builders). The session crate's own tests enable it on "
    "the crate's dev edge, and shekyl-p2p-harness's tests enable it on "
    "theirs; the harness library builds its own 1001 from the public Levin "
    "types, so no normal edge names the feature. A shipped session has no "
    "in-memory peer",
    (
        "shekyl-draw-rng",
        "splitmix",
    ): "compiles SplitMix64, the seeded reference generator the relay, "
    "peerlist and relay-privacy tests and the golden vector draw from. It is "
    "not a CSPRNG, and it is not a conformance grade: those crates' own "
    "conformance features are the float graders. The type is "
    "cfg(any(test, feature = \"splitmix\")), so with this feature held to "
    "dev edges no production build can name it: a production draw from "
    "SplitMix64 is a compile error. The production generator is shekyl-relay's "
    "SecureRelayRng over OS entropy",
    (
        "shekyl-relay-privacy",
        "conformance",
    ): "compiles the float goodness-of-fit grader and the timeline "
    "measurement. The daemon-linked build is the integer draws. Enabled "
    "from shekyl-relay's dev edge, which pins the origin publication "
    "budget to the recovery cycle count, and from this crate's own dev "
    "edge for its instruments. A shipped relay does not grade",
    (
        "shekyl-crypto-pq",
        "test-utils",
    ): "exposes test-support helpers: an ephemeral, non-derived hybrid keypair "
    "(generate_ephemeral_keypair_for_tests), an FN-DSA key made undecodable in "
    "place (corrupt_fn_dsa_half_for_tests), the persona's onion-seed derivation "
    "(derive_p_hs_id_seed), and a stored transaction key holding chosen bytes "
    "(StoredTxKey::from_seed_for_tests) for the key store's pinned vectors. A "
    "non-derived key must never reach a wallet. Enabled from dev edges only; shekyl-p-serve's test-signer "
    "no longer forwards it (it never needed it: F-7, CHAIN_FORGE.md CF-1b)",
    (
        "shekyl-ct-balance",
        "seeded-rng",
    ): "PseudoOutBlinds::seeded: a spend's pseudo-out blinds drawn from a "
    "ChaCha20 stream over a caller's seed, the last balancing the outputs' "
    "masks, so the chain forge's spends come out the same every forging "
    "(CHAIN_FORGE.md §5.2, S2). The production blinds are "
    "PseudoOutBlinds::random, over the OS, and a group's from_intent; "
    "forwarded by shekyl-tx-builder's TEST_ONLY seeded-rng only, so no build "
    "that ships has blinds a caller seeds (CF-R9)",
    (
        "shekyl-crypto-pq",
        "seeded-rng",
    ): "exposes deterministic signing: sign_with_ml_dsa_seed, "
    "sign_pqc_auth_for_output_with_ml_dsa_seed and both FN-DSA sign_with_rng_seed, "
    "which sign with a caller's seed in place of the OS's. For KATs, "
    "instruction-count benches and the chain forge's byte-identical chains "
    "(CHAIN_FORGE.md §5.3, seam T3); no build that ships has these symbols, so "
    "no production signer can be handed a seed (CF-R9)",
    (
        "shekyl-fcmp",
        "seeded-rng",
    ): "exposes the provers' seeded forms, proof::prove_with_rng and "
    "proof::prove_membership_only_with_rng, which take their randomness from a "
    "caller's generator (CHAIN_FORGE.md §5.3, seam T1). The production entry "
    "points, prove and prove_membership_only, draw from the OS; no build that "
    "ships has a prover that takes its caller's randomness (CF-R9, CF-F12). "
    "Reached through shekyl-verify-cost's TEST_ONLY seeded-rng forward",
    (
        "shekyl-verify-cost",
        "seeded-rng",
    ): "compiles the crate's fixtures (relay, door, connect), each proving through "
    "shekyl-fcmp's seeded prover so a run is byte-identical and the drift gate's "
    "instruction counts hold still; forwards shekyl-fcmp/seeded-rng. Enabled by "
    "the crate's own dev edge for its benches and pins; without it the library "
    "is empty, and nothing that ships depends on this crate",
    (
        "shekyl-tx-builder",
        "seeded-rng",
    ): "exposes the signers' seeded forms (sign_transaction_with_terms_seeded, "
    "sign_pqc_auths_seeded, open_spend_seeded, prove_backing_membership_seeded), "
    "which draw the range proof, the pseudo-out blinds, the membership proof and "
    "the ML-DSA nonces from a caller's seed (CHAIN_FORGE.md §5.3, seam T2). "
    "Forwards shekyl-fcmp's, shekyl-crypto-pq's and shekyl-ct-balance's "
    "seeded-rng; the production signers draw from the OS, and no build that "
    "ships has one that takes its caller's randomness (CF-R9)",
    (
        "shekyl-harness-spender",
        "seeded-rng",
    ): "exposes seeded building (SpendPlan, Spender::drawing, "
    "Persona::with_signing_seed): each spend's seeds are drawn on the planning "
    "thread and handed to that spend, and a persona's ML-DSA randomness comes "
    "from its own seed, so a chain built twice comes out byte for byte the same "
    "(CHAIN_FORGE.md §5.3, seam T4). Forwards shekyl-tx-builder's and "
    "shekyl-crypto-pq's seeded-rng. The crate is test support reached through dev "
    "edges only; this row keeps the seeded surface there too",
    (
        "shekyl-harness-wallet",
        "seeded-rng",
    ): "exposes the fixture coinbase (coinbase.rs: paying, repay, paid), whose "
    "transaction key is pinned per height through shekyl-crypto-pq's "
    "TxKey::seeded (R-21), so one recipient's coinbase at one height is the same "
    "bytes in every run. Forwards shekyl-crypto-pq's seeded-rng; forwarded by "
    "shekyl-chain-rules' TEST_ONLY harness and shekyl-harness-spender's "
    "TEST_ONLY seeded-rng (CF-F5's rule accepts both), and enabled on the store's, "
    "the ingest's and the rules crate's dev edges. A shipped build has no coinbase "
    "a caller can pin",
    (
        "shekyl-network",
        "harness",
    ): "exposes HARNESS_NETWORK_ID, the id a harness chain that mines its own "
    "genesis is judged under (Trust::UNPINNED): no network's row has it, and no "
    "build that ships has the constant (CHAIN_FORGE.md CF-R15; deleted in CF-5). "
    "Forwarded by shekyl-chain-rules' TEST_ONLY harness feature (CF-F5's rule "
    "accepts the forward), and enabled from the dev edges of the crates whose "
    "tests sign or judge under it",
}

# (owning crate, feature) → (the one crate that may enable it, why it exists).
# A row is the declaration that the feature dies with its enabler; the feature
# and its row land together.
CONSUMER_OWNED: dict[tuple[str, str], tuple[str, str]] = {
    (
        "shekyl-noise",
        "rekey-timing",
    ): (
        "shekyl-p2p-transport",
        "runs one rekey HKDF so the C5 bench can time it apart from a session "
        "(BA-I22). The derived keys stay in the crate; the function returns "
        "nothing. The bench is the one caller, and the feature dies with it",
    ),
    (
        "randomx-v2-sys",
        "full-dataset",
    ): (
        "shekyl-randomx-differential",
        "the five miner symbols (randomx_get_flags and the dataset functions) "
        "exist for the Hole-1 parity harness. The light oracle build does not "
        "enable them. A second crate enabling the feature is the isolation "
        "failure this row exists to catch, and the feature dies with the harness",
    ),
}

# (owning crate, feature) → why it is an ordinary, permanent feature. The third
# category, so that a governed crate's feature table can be exhaustively
# categorized without forcing every feature into the two special classes.
# `shekyl-chain-ingest`'s three (its manifest's own words): the pipeline's
# actor runtime, the corpus fetcher's RPC client, and the replay CLI — the
# production surfaces its consumers choose between (`shekyl-chain-sync-runtime`
# and `shekyl-p2p-harness` take `pipeline` alone with `default-features =
# false`; `shekyl-chain-sync` takes none).
PERMANENT: dict[tuple[str, str], str] = {
    ("shekyl-gbp", "std"): "the std build of the Generalized Bulletproofs proof system, which every shipped consumer "
    "takes (its consumers forward their own `std` to it). A production surface, inherited "
    "with the crate when it became first-party (2026-12-04)",
    ("shekyl-gbp-circuit", "std"): "the std build of its circuit abstraction, which every shipped consumer "
    "takes (its consumers forward their own `std` to it). A production surface, inherited "
    "with the crate when it became first-party (2026-12-04)",
    ("shekyl-ec-gadgets", "std"): "the std build of the embedded-curve gadgets, which every shipped consumer "
    "takes (its consumers forward their own `std` to it). A production surface, inherited "
    "with the crate when it became first-party (2026-12-04)",
    ("shekyl-ec-divisors", "std"): "the std build of the divisor calculator, which every shipped consumer "
    "takes (its consumers forward their own `std` to it). A production surface, inherited "
    "with the crate when it became first-party (2026-12-04)",
    ("shekyl-fcmp-membership", "std"): "the std build of the full-chain membership proof, which every shipped consumer "
    "takes (its consumers forward their own `std` to it). A production surface, inherited "
    "with the crate when it became first-party (2026-12-04)",
    ("shekyl-ec-divisors", "ed25519"): "the Ed25519 (Wei25519) `DivisorCurve`, the "
    "prover's divisors over the output curve (shekyl-fcmp, shekyl-fcmp-proofs and its build "
    "script, shekyl-engine-core). A production surface, inherited with the crate when it "
    "became first-party (2026-12-04)",
    ("shekyl-frost", "ed25519"): "FROST over Ed25519 through shekyl-ed25519, the threshold spend's signing (shekyl-fcmp's "
    "and shekyl-fcmp-proofs' normal edges). A production surface, inherited with the crate "
    "when it became first-party (2026-12-04)",
    ("shekyl-frost", "ristretto"): "FROST over Ristretto through shekyl-ed25519. No crate here enables it; inherited with "
    "the crate when it became first-party (2026-12-04)",
    ("shekyl-schnorr", "std"): "the std build of the Schnorr signatures under FROST's DKG, which shekyl-frost takes. A "
    "production surface, inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-schnorr", "aggregate"): "half-aggregated Schnorr signatures. No crate here enables it; inherited with the crate "
    "when it became first-party (2026-12-04)",
    ("shekyl-schnorr", "transcript"): "the optional transcript dependency, which `aggregate` turns on (a dependency's name as a "
    "feature). No crate here enables it; inherited with the crate when it became first-party "
    "(2026-12-04)",
    ("shekyl-dkg", "std"): "the std build of the DKG's key types, which shekyl-frost, shekyl-dkg-dealer and "
    "shekyl-dkg-recovery take. A production surface, inherited with the crate when it became "
    "first-party (2026-12-04)",
    ("shekyl-dkg", "borsh"): "borsh serialization of the DKG's key types. No crate here enables it; inherited with the "
    "crate when it became first-party (2026-12-04)",
    ("shekyl-dkg-dealer", "std"): "the std build of the trusted dealer's key generation, which shekyl-fcmp's multisig "
    "dealer split takes. A production surface, inherited with the crate when it became "
    "first-party (2026-12-04)",
    ("shekyl-dkg-recovery", "std"): "the std build of the group-key recovery, which shekyl-frost's test harness takes (its "
    "`tests` feature and dev-dependencies); no production edge reaches the crate "
    "(shipped_graph.py NOT_SHIPPED). Inherited with the crate when it became first-party "
    "(2026-12-04)",
    ("shekyl-multiexp", "std"): "the std build of the multi-scalar multiplication, which the FCMP++ prover and verifier "
    "take. A production surface, inherited with the crate when it became first-party "
    "(2026-12-04)",
    ("shekyl-multiexp", "alloc"): "the alloc build without std, which `std` and `batch` turn on and the FCMP++ crates take. "
    "A production surface, inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-multiexp", "batch"): "the batch verifier (`BatchVerifier`), which the FCMP++ verifier, shekyl-gbp, "
    "shekyl-frost and shekyl-schnorr take. A production surface, inherited with the crate "
    "when it became first-party (2026-12-04)",
    ("shekyl-ed25519", "std"): "the std build of the Ed25519 and Ristretto groups and their field, which every Ed25519 "
    "consumer here takes. A production surface, inherited with the crate when it became "
    "first-party (2026-12-04)",
    ("shekyl-ed25519", "alloc"): "the alloc build without std, which `std` turns on. A production surface, inherited with "
    "the crate when it became first-party (2026-12-04)",
    ("shekyl-ciphersuite", "std"): "the std build of the `Ciphersuite` trait, which every ciphersuite consumer here takes. A "
    "production surface, inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-ciphersuite", "alloc"): "the alloc build without std, which `std` turns on, with std-shims' collections. A "
    "production surface, inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-ciphersuite", "std-shims"): "the optional std-shims dependency, which `alloc` turns on (a dependency's name as a "
    "feature). Inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-transcript", "tests"): "the transcript's generic test routine "
    "(`tests::test_transcript`), public under this feature for a downstream crate's tests; it "
    "holds no key or generator, so nothing in it is unsafe in a build. No crate here enables "
    "it (so it is not TEST_ONLY, which needs a dev enabler); inherited with the crate when it "
    "became first-party (2026-12-04)",
    ("shekyl-transcript", "std"): "the std build of the transcripts, which every transcript consumer here takes. A "
    "production surface, inherited with the crate when it became first-party (2026-12-04)",
    ("shekyl-transcript", "recommended"): "the Blake2b-based `RecommendedTranscript`, the FCMP++ and FROST transcripts "
    "(shekyl-fcmp, shekyl-fcmp-proofs, shekyl-frost). A production surface, inherited with "
    "the crate when it became first-party (2026-12-04)",
    ("shekyl-transcript", "blake2"): "the optional blake2 dependency, which `recommended` turns on (a dependency's name as a "
    "feature). A production surface, inherited with the crate when it became first-party "
    "(2026-12-04)",
    ("shekyl-transcript", "merlin"): "the optional merlin (STROBE) dependency, the Merlin transcript. No crate here enables "
    "it; inherited with the crate when it became first-party (2026-12-04)",
    (
        "shekyl-helioselene",
        "std",
    ): "the std build of the Helios/Selene curve cycle, which every shipped "
    "consumer takes (shekyl-curve-generators and shekyl-fcmp-proofs forward "
    "their own `std` to it). A production surface, inherited with the crate "
    "when it became first-party (2026-11-29)",
    (
        "shekyl-helioselene",
        "alloc",
    ): "the alloc build without std: the divisor-backed curve operations and "
    "std-shims' collections. `std` turns it on. The optional `std-shims` and "
    "`shekyl-ec-divisors` dependencies are enabled with `dep:` and are not features. "
    "A production surface",
    (
        "shekyl-mempool",
        "pool",
    ): "the pool itself: the store, the door, the relay bit, the reconcile "
    "and template selection. On by default, so every daemon-side consumer "
    "takes it; the economics sim takes the crate with default features off "
    "for CEN-M10's store-free policy (the limit, the two orders, the "
    "eviction walks), which ESR-17 calls rather than restates",
    (
        "shekyl-network",
        "serde",
    ): "the network's lowercase name on the wire and in files: shekyl-address "
    "and shekyl-rpc-types serialize the one Network type with it (the RPC's "
    "`regtest`, NETWORK_IDENTITY.md NI-Q1). A production surface, not a test "
    "seam",
    (
        "shekyl-chain-ingest",
        "bench-internals",
    ): "the bench capture's selector: scripts/bench/capture_rust_baseline.sh "
    "passes it, with `harness`, to build benches/block_path_iai.rs and the "
    "four benches that read or serve from the same store (serve_bodies, "
    "bodies_decode, block_template, wallet_block_read), and it "
    "compiles bench_support.rs, the connector's form, validate and connect "
    "calls made on one thread over a committed corpus. It turns on the "
    "optional tempfile edge for the bench store's directory and enables no "
    "other feature; no dependency edge names it",
    (
        "shekyl-chain-sync",
        "cs2-long-run",
    ): "the floor-device job's selector: the cs2-long-run workflow passes it "
    "on the command line, and no crate enables it. It gates one "
    "cfg(all(test, feature)) module (long_run.rs), so it adds nothing to "
    "any build but that job's test binary",
    (
        "shekyl-chain-ingest",
        "pipeline",
    ): "the sequencer and the validate+connect actor (kameo/tokio) "
    "— the one stateful stage is an actor (RD-Q11)",
    (
        "shekyl-chain-ingest",
        "fetch",
    ): "the corpus fetcher over the daemon RPC contract",
    (
        "shekyl-chain-ingest",
        "replay-cli",
    ): "the shekyl-chain-replay binary: argument parsing, HTTP transport, "
    "and the settlement schedule the replay resolves rules from",
    (
        "shekyl-chain-ingest",
        "producer",
    ): "the bundle producer's read path (SO-D12 increment 4c): the fetch "
    "scheduler, its store-backed facts and the producer's task. The node "
    "takes it by default; a crate that takes `pipeline` alone "
    "(shekyl-chain-sync-runtime, shekyl-p2p-harness) has no shard-fetch "
    "client in its graph (SF-D4)",
    (
        "shekyl-bundle-producer",
        "fetch",
    ): "the producer's challenge read over the fetch scheduler. Off by "
    "default because the ring alone is linked through the ingest crate's "
    "`pipeline`, which shekyl-chain-sync-runtime and shekyl-p2p-harness take "
    "alone; the ingest crate's `producer` feature turns it on for the node",
    (
        "shekyl-fcmp",
        "std",
    ): "the crate's std build, on by default; every consumer takes it",
    (
        "shekyl-fcmp",
        "multisig",
    ): "the threshold spend: frost_sal's dealer split, share loader and FROST "
    "SAL drivers over shekyl-frost, and the fcmp-proofs multisig SAL. Off by "
    "default so a solo build links no FROST code; the multisig wallet's "
    "signing ceremony takes it on a normal edge (shekyl-multisig)",
}

# Crates whose feature table must be exhaustively categorized (third limb).
# Adding a crate here is the declaration that no feature of it may exist
# uncategorized; every listed crate is clean at registration
# (`shekyl-chain-store` declared none at registration; `shekyl-tor-control-client`,
# `shekyl-chain-rules` and `shekyl-p-host` declare only their TEST_ONLY row —
# `shekyl-chain-rules` joined 2026-09-19 when the fourth limb fired on
# `harness` in CI, the first cross-crate feature declared after the limb
# landed; `shekyl-p-host` joined 2026-10-07 when the limb fired on
# `test-signer`, first enabled across a crate boundary by the SH-2
# serving-task tests in `shekyl-engine-core`). `shekyl-chain-ingest`
# joined 2026-10-06 in the commit that declared its own `harness`
# (TEST_ONLY, one dev enabler); its three production features are the first
# PERMANENT rows. `shekyl-draw-rng` joined 2026-10-12, the commit that created
# it: `splitmix` is its only feature and is enabled across a crate boundary
# from its first day (three dev edges). The name is the generator. It is not
# the `conformance` grader feature those consumers also carry.
# `shekyl-chain-sync` joined 2026-10-23 (CS-3). It is the pure model; its
# one feature is the floor job's `cs2-long-run`, and its runtime half is the
# separate crate `shekyl-chain-sync-runtime` (Rick, 2026-10-23).
# `shekyl-chain-sync-runtime` joined 2026-11-04, the commit that declared
# `publish-for-test` for shekyl-node's follower tests. That is its only
# feature, and it is test-only.
# `shekyl-bundle-producer` joined 2026-10-25, the commit whose ingest
# feature first enables its `fetch` (`SO-D12` increment 4c).
# `shekyl-p2p-session` joined 2026-11-05 (the p2p remnant cutover, PR #1272):
# its `harness` feature is enabled across a crate boundary by
# shekyl-p2p-harness's tests. That is its only feature, and it is test-only.
# `randomx-v2-sys` joined 2026-11-06, the commit that declared
# `full-dataset` for shekyl-randomx-differential's Hole-1 bins. That is
# its only feature. It is consumer-owned: the light differential build
# does not enable it, and the feature dies with the harness.
# `shekyl-relay-privacy` joined 2026-11-06: `conformance` is its only
# feature, and shekyl-relay's dev edge enables it for the origin-budget
# pin. The crate's own tests enable it too; no normal edge does.
# `shekyl-fcmp` joined 2026-11-13 (multisig slice 3 PR-B), the commit whose
# move of the end-to-end spend test into shekyl-multisig first enabled its
# `multisig` from another crate. Both its features are PERMANENT.
# `shekyl-p-store` joined 2026-11-20, the commit that declared `test-tamper`
# for shekyl-engine-core's serve-fault walk. That is its only feature, and
# it is test-only.
# `shekyl-os-account` joined 2026-11-23, the commit that declared `test-fixture`
# for the tests that start or lock a daemon. That is its only feature, and it
# is test-only.
# `shekyl-logging` joined 2026-11-28, the commit that declared `audit` for
# the four binaries' log-category tests. That is its only feature, and it is
# test-only.
# `shekyl-helioselene` joined 2026-11-29, when the move into the workspace
# made `std` a feature other crates enable (`shekyl-curve-generators` and
# `shekyl-fcmp-proofs` forward it). Its features are `std` and `alloc`.
# The optional `std-shims` and `shekyl-ec-divisors` dependencies are `dep:` names,
# not features: the code is cfg'd on `alloc`.
# `shekyl-rpc-rendezvous` joined 2026-12-13 (RT-W14 step 3), the commit that
# declared `test-override` for the presence stand-in shekyl-rpc-transport's
# test-override forwards. That is its only feature, and it is test-only.
#
# serai's nine crypto crates (shekyl-frost, shekyl-schnorr, shekyl-dkg,
# shekyl-dkg-dealer, shekyl-dkg-recovery, shekyl-multiexp, shekyl-ed25519,
# shekyl-ciphersuite, shekyl-transcript) joined 2026-12-04, when the move into
# the workspace made their features ones other crates enable. Their feature
# tables are serai's, every one categorized; an optional dependency named
# without `dep:` is a feature of that name, and is categorized as one.
#
# This set is opt-in — the crates named below, out of a workspace approaching
# seventy — so exhaustiveness holds *within* governance. The rule for joining: **a crate
# joins this set in the commit that first declares a feature another crate
# enables.** A feature only its own tests or its own `default` turn on does
# not trigger it; one that crosses a crate boundary does, because that edge
# is what every limb above is about. The rule is not remembered: the fourth
# limb (`check_trigger`) reads it off `cargo metadata` and goes red on an
# ungoverned crate that meets it. (The first draft named this as a residual
# left open, on the argument that governing everything is churn; detecting
# the trigger is a different, nearly free thing, and it is what landed.)
GOVERNED_OWNERS: frozenset[str] = frozenset(
    {
        "shekyl-win-sec",
        "shekyl-processor-budget",
        "shekyl-rpc-transport",
        "shekyl-rpc-rendezvous",
        "shekyl-wire",
        "shekyl-archival-retention",
        "shekyl-chain-store",
        "shekyl-tor-control-client",
        "shekyl-tor-supervisor",
        "shekyl-chain-rules",
        "shekyl-p-host",
        "shekyl-chain-ingest",
        "shekyl-draw-rng",
        "shekyl-noise",
        "shekyl-chain-sync",
        "shekyl-chain-sync-runtime",
        "shekyl-mempool",
        "shekyl-bundle-producer",
        "shekyl-curve-tree",
        "shekyl-p2p-session",
        "shekyl-relay-privacy",
        "shekyl-network",
        "randomx-v2-sys",
        "shekyl-fcmp",
        "shekyl-crypto-pq",
        "shekyl-tx-builder",
        "shekyl-harness-spender",
        "shekyl-harness-wallet",
        "shekyl-ct-balance",
        "shekyl-p-store",
        "shekyl-os-account",
        "shekyl-logging",
        "shekyl-helioselene",
        "shekyl-gbp",
        "shekyl-gbp-circuit",
        "shekyl-ec-gadgets",
        "shekyl-ec-divisors",
        "shekyl-fcmp-membership",
        "shekyl-frost",
        "shekyl-schnorr",
        "shekyl-dkg",
        "shekyl-dkg-dealer",
        "shekyl-dkg-recovery",
        "shekyl-multiexp",
        "shekyl-ed25519",
        "shekyl-ciphersuite",
        "shekyl-transcript",
    }
)

Hit = tuple[str, str, str]  # feature, consumer, edge kind

# Crates that met the governance trigger before the fourth limb existed
# (measured 2026-09-19 on the S-TX pre-flight, PR #786, forwarding included)
# and are not yet governed. Each entry records its EXACT hit set — (feature,
# consumer, edge kind) — so a new feature or enabler on a listed crate is red,
# and a vanished hit is red until deleted. Shrink-only: a crate leaves this
# list by joining GOVERNED_OWNERS
# with its features categorized (FOLLOWUPS "Thirteen crates meet the feature-
# governance trigger ungoverned", Target: pre-genesis; shekyl-crypto-pq left
# with CF-1b, governed). Entries marked FINDING enable
# a test-named feature on a NORMAL edge — the very shape TEST_ONLY refuses —
# and are governed first. Forwarding raised the count from twelve to fifteen
# (shekyl-curve-io, shekyl-curve-primitives, shekyl-fcmp are reached only by
# forwarded `std` / `multisig` features) and added the two forwarded
# normal-edge test paths named in the FINDING notes.
MET_TRIGGER_UNGOVERNED_AT_REGISTRATION: dict[str, tuple[str, frozenset[Hit]]] = {
    "shekyl-curve-generators": (
        "categorization only. The two normal-edge `std` hits are the build-edge "
        "forwards of shekyl-bulletproofs' and shekyl-fcmp-proofs' own `std`, seen "
        "on the normal edge each crate also has to this one once forwards were "
        "recorded per edge (CHAIN_FORGE.md CF-F5, 2026-11-14): the same forwards, "
        "not new enablers.",
        frozenset({
            ("std", "shekyl-bulletproofs", "build"),
            ("std", "shekyl-bulletproofs", "normal"),
            ("std", "shekyl-fcmp-proofs", "normal"),
            ("std", "shekyl-curve-primitives", "normal"),
            ("std", "shekyl-fcmp-proofs", "build"),
            ("std", "shekyl-scanner", "normal"),
        }),
    ),
    "shekyl-curve-io": (
        "categorization only",
        frozenset({
            ("std", "shekyl-bulletproofs", "normal"),
            ("std", "shekyl-curve-generators", "normal"),
            ("std", "shekyl-scanner", "normal"),
        }),
    ),
    "shekyl-curve-primitives": (
        "categorization only",
        frozenset({
            ("std", "shekyl-bulletproofs", "normal"),
            ("std", "shekyl-scanner", "normal"),
        }),
    ),
    "shekyl-engine-core": (
        "categorization only",
        frozenset({
            ("test-helpers", "shekyl-wallet-rpc", "dev"),
            ("test-helpers", "shekyl-chain-ingest", "dev"),
        }),
    ),
    "shekyl-fcmp-proofs": (
        "categorization only. The shekyl-wire normal `std` edge (CEN-I4's move, "
        "ICD-R1, 2026-11-23) is the transaction weight model's: shekyl-wire calls "
        "the const proof-size functions, and `std` is not a test feature.",
        frozenset({
            ("std", "shekyl-wire", "normal"),
            ("compile-time-generators", "shekyl-engine-core", "dev"),
            ("compile-time-generators", "shekyl-engine-core", "normal"),
            ("compile-time-generators", "shekyl-fcmp", "normal"),
            ("multisig", "shekyl-fcmp", "normal"),
            ("std", "shekyl-engine-core", "dev"),
            ("std", "shekyl-engine-core", "normal"),
            ("std", "shekyl-fcmp", "normal"),
        }),
    ),
    "shekyl-p-serve": (
        "FINDING: test-signer enabled on NORMAL edges by shekyl-sp-t3-spike (direct) and shekyl-p-host (forwarded via its own test-signer). "
        "The shekyl-archival-fetch-sched dev edge (2026-10-08) is the scheduler's loopback test signing a real serve behind the SOCKS shim — the same shape as shekyl-p-fetch's. "
        "The shekyl-bundle-producer dev edge (2026-10-25, SO-D12 increment 4c) is the producer's challenge read against a receipt-signing serve behind the same shim — the same shape again; "
        "the shekyl-chain-ingest dev edge (same date) is the producer's gate test, whose live-path arm serves under an identity test key; "
        "the shekyl-p-loopback dev edge (2026-12-26, BA-T60) is the serve-pace probe's holder, production's serving host signing under the ephemeral test signer, in an ignored hand-run test of a crate nothing shipped builds. "
        "Its bench-internals dev edge (2026-12-27, BA-T63) is the probe's socket holder, which runs the endpoint's connection handler on a Unix socket before the cutover lets the endpoint bind one (SERVE_TARGET_SOCKET.md §10 item 2). "
        "The test-support dev edges (2026-12-28, the serve target cutover, SH-4 to SH-10) are the tests that serve a shard binding the endpoint at a place of their own; test-support is a TEST_ONLY row. "
        "The two test-signer dev hits of the same date are existing enablers seen on a new dev edge: shekyl-p-host's test-signer forward on its dev edge to this crate (taken for test-support), and the spike's loopback client-leg test, which names test-signer beside test-support on its own dev edge. "
        "The shekyl-daemon dev edge (2027-01-01, SF-D14) is the daemon's live test of a challenge read through its managed Tor: "
        "a holder serving the fixture shard under the ephemeral test signer, at a place of its own (test-support), in an ignored test; dev edge only.",
        frozenset({
            ("test-support", "shekyl-daemon", "dev"),
            ("test-signer", "shekyl-daemon", "dev"),
            ("test-support", "shekyl-archival-fetch-sched", "dev"),
            ("test-support", "shekyl-bundle-producer", "dev"),
            ("test-support", "shekyl-chain-forge", "dev"),
            ("test-support", "shekyl-chain-ingest", "dev"),
            ("test-support", "shekyl-engine-core", "dev"),
            ("test-support", "shekyl-p-fetch", "dev"),
            ("test-support", "shekyl-p-host", "dev"),
            ("test-support", "shekyl-sp-t3-spike", "dev"),
            ("test-signer", "shekyl-p-host", "dev"),
            ("test-signer", "shekyl-sp-t3-spike", "dev"),
            ("bench-internals", "shekyl-p-loopback", "dev"),
            ("test-signer", "shekyl-chain-ingest", "dev"),
            ("test-signer", "shekyl-p-loopback", "dev"),
            ("test-signer", "shekyl-archival-fetch-sched", "dev"),
            ("test-signer", "shekyl-bundle-producer", "dev"),
            ("test-signer", "shekyl-p-fetch", "dev"),
            ("test-signer", "shekyl-p-host", "normal"),
            ("test-signer", "shekyl-sp-t3-spike", "normal"),
        }),
    ),
    "shekyl-pow-randomx": (
        "FINDING: test-internals enabled on a NORMAL edge by shekyl-randomx-differential",
        frozenset({
            ("test-internals", "shekyl-randomx-differential", "normal"),
        }),
    ),
    "shekyl-rpc-client": (
        "categorization only. The console client's `std` hit left with "
        "shekyl-daemon-ctl (R8); the remaining hits are the ones that crate's "
        "deletion did not own.",
        frozenset({
            ("std", "shekyl-engine-core", "normal"),
            ("std", "shekyl-rpc-transport", "normal"),
            ("std", "shekyl-scanner", "normal"),
            ("std", "shekyl-wallet-rpc", "normal"),
        }),
    ),
    "shekyl-scanner": (
        "categorization only. The normal-edge test-utils hit is shekyl-engine-core's "
        "`test-helpers = [\"shekyl-scanner/test-utils\"]` forward, seen on the normal "
        "edge engine-core also has to this crate once forwards were recorded per edge "
        "(CHAIN_FORGE.md CF-F5, 2026-11-14). It is on only when test-helpers is, and "
        "test-helpers' only enablers are dev edges (shekyl-engine-core's own entry "
        "below); the gate holds that once engine-core is governed with test-helpers "
        "as a TEST_ONLY row, whose forwards CF-F5 then accepts.",
        frozenset({
            ("test-utils", "shekyl-engine-core", "dev"),
            ("test-utils", "shekyl-engine-core", "normal"),
            ("test-utils", "shekyl-wallet-rpc", "dev"),
        }),
    ),
    "shekyl-standoff": (
        "categorization only",
        frozenset({
            ("conformance", "shekyl-engine-core", "normal"),
            ("conformance", "shekyl-staking-sim", "dev"),
            ("gf7-hooks", "shekyl-engine-core", "normal"),
            # The standalone feature forwards gf7-hooks to this
            # alias on both edges. The economics library consumer disables
            # defaults, checked by gf7-no-emit-guard on the resolved graph.
            ("gf7-hooks", "shekyl-staking-sim", "normal"),
            ("gf7-hooks", "shekyl-staking-sim", "dev"),
        }),
    ),
    "shekyl-types": (
        "categorization only",
        frozenset({
            ("schema", "shekyl-engine-state", "normal"),
        }),
    ),
    "shekyl-units": (
        "categorization only",
        frozenset({
            ("schema", "shekyl-engine-state", "normal"),
        }),
    ),
}

RUST_DIR = Path(__file__).resolve().parents[2] / "rust"


def cargo_metadata() -> dict:
    """Workspace members and their declared dependency edges (no resolve graph)."""
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=RUST_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode != 0:
        sys.exit(f"cargo metadata failed ({out.returncode}):\n{out.stderr}")
    return json.loads(out.stdout)


# One enablement: `consumer` turns on `feature` of `owner` over a dependency
# edge of `kind`, either directly (`via = "edge"`) or by **feature forwarding**
# — an entry `"<dep>/<feature>"` or `"<dep>?/<feature>"` in the consumer's own
# feature table (`via = "feature:<name>"`). Cargo activates the forwarded
# feature whenever the consumer's feature is on, so a forwarded activation is
# an enablement for every limb here (PR #786 review round 4: the direct-edge
# view let a forwarded second consumer bypass the sole-enabler check, and hid
# a cross-crate feature from the trigger). The dep name in a forward is the
# consumer's *alias* for it (`package = "..."` renames), resolved through the
# consumer's dependency list; `"dep:<name>"` entries enable an optional
# dependency and no feature, and are not enablements.
#
# **One forward, every edge (`CHAIN_FORGE.md` `CF-F5`).** A consumer may name
# the same owner on more than one edge (a normal dependency and a dev one).
# Cargo applies a forward to whichever of those edges a build activates, so a
# forward is recorded once per edge the alias names. Recording it once, for
# the edge the manifest happened to list last, let a forward over a normal
# edge pass as dev.
Enablement = tuple[str, str, str, str, str]  # owner, feature, consumer, kind, via


def enablements(meta: dict) -> list[Enablement]:
    """Every (owner, feature, consumer, kind, via) in one `cargo metadata`
    document — direct edges and forwarded features alike."""
    members = {p["name"] for p in meta["packages"]}
    out: list[Enablement] = []
    for consumer in meta["packages"]:
        alias_to_edges: dict[str, list[tuple[str, str]]] = {}
        for dep in consumer["dependencies"]:
            kind = dep.get("kind") or "normal"
            alias = dep.get("rename") or dep["name"]
            edges = alias_to_edges.setdefault(alias, [])
            if (dep["name"], kind) not in edges:
                edges.append((dep["name"], kind))
            for feature in dep.get("features", []):
                out.append((dep["name"], feature, consumer["name"], kind, "edge"))
        for fname, entries in consumer.get("features", {}).items():
            for entry in entries:
                if "/" not in entry or entry.startswith("dep:"):
                    continue
                alias, feature = entry.split("/", 1)
                alias = alias.rstrip("?")
                for owner, kind in alias_to_edges.get(alias, []):
                    if owner in members:
                        out.append((owner, feature, consumer["name"], kind, f"feature:{fname}"))
    return out


def check_test_only(
    meta: dict,
    registry: dict[tuple[str, str], str],
    all_enablements: list[Enablement] | None = None,
) -> list[str]:
    """The test-only limb, over one `cargo metadata` document: every feature
    in `registry` is declared, enabled by no other feature of its owner, by
    no non-dev edge, and by at least one dev edge.

    One exception, and it is the only one (`CHAIN_FORGE.md` `CF-F5`): a
    forward over a non-dev edge passes when the feature that forwards it is
    itself a row of `registry`. That row's own limbs keep the forwarding
    feature on dev edges only, so the forward is on only in the builds the
    row allows. A forward from any other feature over a normal edge is red.
    Such a forward also answers the subject check below: the chain it
    starts ends in a dev edge, because the forwarding row needs one.
    """
    packages = {p["name"]: p for p in meta["packages"]}
    if all_enablements is None:
        all_enablements = enablements(meta)
    failures: list[str] = []
    for (owner, feature), why in sorted(registry.items()):
        # Subject assertion: the feature must exist where it is claimed to.
        pkg = packages.get(owner)
        if pkg is None:
            failures.append(
                f"{owner}: registered in TEST_ONLY but is not a workspace member — "
                f"stale row, or the crate was renamed"
            )
            continue
        features_map = pkg.get("features", {})
        if feature not in features_map:
            failures.append(
                f"{owner}: no feature `{feature}` — TEST_ONLY names a feature this "
                f"crate does not declare, so every edge check below is vacuous"
            )
            continue

        # Owner-side enablement ships the arm to every consumer, including
        # those whose edges never name it. `default` is the loud case;
        # any other feature that lists this one is the same hole with a
        # different name.
        for other, enables in sorted(features_map.items()):
            if other == feature:
                continue
            if feature in enables:
                failures.append(
                    f"{owner}: feature `{other}` enables `{feature}` — this "
                    f"feature {why}, and an intra-crate enablement puts it in "
                    f"every build that takes `{other}` (including `default`). "
                    f"Keep `{feature}` as a standalone empty feature enabled "
                    f"only from a consumer's [dev-dependencies] edge."
                )

        dev_enablers: list[str] = []
        for o, f, consumer, kind, via in all_enablements:
            if o != owner or f != feature:
                continue
            if kind == "dev":
                dev_enablers.append(consumer)
                continue
            if via.startswith("feature:") and (consumer, via[len("feature:"):]) in registry:
                dev_enablers.append(consumer)
                continue
            how = "on a" if via == "edge" else f"by forwarding (`{via}`) over a"
            failures.append(
                f"{consumer}: enables `{owner}/{feature}` {how} {kind} "
                f"dependency edge — this feature {why}, and a non-dev edge puts "
                f"it in builds that ship. Move the feature to the "
                f"[dev-dependencies] edge, or forward it only from a feature "
                f"that is itself TEST_ONLY."
            )

        if not dev_enablers:
            failures.append(
                f"{owner}/{feature}: no dev-dependency edge enables it, directly or "
                f"through a TEST_ONLY feature's forward. Either the "
                f"consumer stopped needing it (delete the feature and this row) or "
                f"the edge was renamed — until one is true, the non-dev check above "
                f"passes without a subject."
            )
    return failures


def check_consumer_owned(
    meta: dict, registry: dict[tuple[str, str], tuple[str, str]]
) -> list[str]:
    """The consumer-owned limb, over one `cargo metadata` document."""
    packages = {p["name"]: p for p in meta["packages"]}
    all_enablements = enablements(meta)
    failures: list[str] = []
    for (owner, feature), (enabler, why) in sorted(registry.items()):
        pkg = packages.get(owner)
        if pkg is None:
            failures.append(
                f"{owner}: registered in CONSUMER_OWNED but is not a workspace member"
            )
            continue
        features_map = pkg.get("features", {})
        if feature not in features_map:
            failures.append(
                f"{owner}: no feature `{feature}` — CONSUMER_OWNED names a feature "
                f"this crate does not declare; the row is stale or the feature was "
                f"renamed without it"
            )
            continue
        if enabler not in packages:
            failures.append(
                f"{owner}/{feature}: its one consumer `{enabler}` is no longer a "
                f"workspace member — the feature has outlived the thing it existed "
                f"for ({why}). Delete the feature, every `#[cfg(feature = "
                f"\"{feature}\")]` item under it, and this row, in one commit."
            )
            continue
        for other, enables in sorted(features_map.items()):
            if other != feature and feature in enables:
                failures.append(
                    f"{owner}: feature `{other}` enables `{feature}` — a "
                    f"consumer-owned feature is enabled from its consumer's edge "
                    f"only, never from the owner's own feature table"
                )
        enablers = sorted(
            {c for (o, f, c, _k, _v) in all_enablements if o == owner and f == feature}
        )
        if not enablers:
            failures.append(
                f"{owner}/{feature}: declared, and no crate enables it — an "
                f"unowned feature whose cfg'd items no build compiles. Either "
                f"`{enabler}` dropped it (delete the feature and this row) or its "
                f"edge was renamed."
            )
        for extra in enablers:
            if extra != enabler:
                failures.append(
                    f"{extra}: enables `{owner}/{feature}`, which is owned by "
                    f"`{enabler}` alone ({why}) — a second consumer has taken a "
                    f"dependency on code that dies with the first. Give the "
                    f"second consumer its own read, or rule the feature "
                    f"permanent and delete this row."
                )
    return failures


def check_exhaustive(
    meta: dict,
    governed: frozenset[str],
    *registries: dict,
) -> list[str]:
    """Every feature a governed crate declares is in exactly one registry."""
    packages = {p["name"]: p for p in meta["packages"]}
    failures: list[str] = []
    categorized: dict[tuple[str, str], int] = {}
    for reg in registries:
        for key in reg:
            categorized[key] = categorized.get(key, 0) + 1
    for key, n in sorted(categorized.items()):
        if n > 1:
            failures.append(
                f"{key[0]}/{key[1]}: registered in {n} categories — a feature is "
                f"test-only, consumer-owned or permanent, never two of them"
            )
    for owner in sorted(governed):
        pkg = packages.get(owner)
        if pkg is None:
            failures.append(
                f"{owner}: named in GOVERNED_OWNERS but is not a workspace member"
            )
            continue
        for feature in sorted(pkg.get("features", {})):
            if feature == "default":
                continue
            if (owner, feature) not in categorized:
                failures.append(
                    f"{owner}: declares feature `{feature}` that no registry names — "
                    f"add it to TEST_ONLY, CONSUMER_OWNED or PERMANENT in the commit "
                    f"that declares it; an uncategorized feature is the door the "
                    f"consumer-owned checks do not stand at"
                )
    return failures


def crates_meeting_trigger(meta: dict) -> dict[str, set[tuple[str, str, str]]]:
    """Owner → {(feature, enabling crate, edge kind)} for every workspace
    feature some *other* member's edge enables — the governance trigger."""
    members = {p["name"]: p for p in meta["packages"]}
    hits: dict[str, set[tuple[str, str, str]]] = {}
    for owner, feature, consumer, kind, _via in enablements(meta):
        # A crate's edge on itself is how it turns a feature on for its own
        # tests; it crosses no boundary and is not the trigger.
        if owner == consumer or owner not in members:
            continue
        if feature in members[owner].get("features", {}):
            hits.setdefault(owner, set()).add((feature, consumer, kind))
    return hits


def check_trigger(
    meta: dict,
    governed: frozenset[str],
    grandfathered: dict[str, tuple[str, frozenset[Hit]]],
) -> list[str]:
    """The fourth limb: a crate that meets the trigger is governed, or every
    one of its hits is grandfathered **exactly** — (feature, consumer, kind).
    An owner-keyed exemption would silently cover every future feature and
    enabler of a listed crate, and stay green when the recorded hit vanished
    while another remained (PR #786 review round 4); the exact set is what
    makes the list genuinely shrink-only."""
    failures: list[str] = []
    hits = crates_meeting_trigger(meta)
    for owner in sorted(hits):
        if owner in governed:
            continue
        recorded = grandfathered.get(owner)
        if recorded is None:
            edges = ", ".join(f"{f} ← {c} ({k})" for f, c, k in sorted(hits[owner]))
            failures.append(
                f"{owner}: declares a feature another crate enables ({edges}) and is "
                f"not in GOVERNED_OWNERS — that is the trigger for joining. Add it, "
                f"and categorize each of its features (TEST_ONLY / CONSUMER_OWNED / "
                f"PERMANENT) in the same commit."
            )
            continue
        _note, recorded_hits = recorded
        for f, c, k in sorted(hits[owner] - recorded_hits):
            failures.append(
                f"{owner}: new cross-crate enablement `{f} ← {c} ({k})` on a "
                f"grandfathered crate — the exception covers only the hits it "
                f"recorded. Join GOVERNED_OWNERS and categorize, or record the hit "
                f"with its reason (the list may not grow by omission)."
            )
    for owner, (_note, recorded_hits) in sorted(grandfathered.items()):
        if owner in governed:
            failures.append(
                f"{owner}: both in GOVERNED_OWNERS and in the grandfather list — "
                f"it has joined; delete its grandfather entry"
            )
            continue
        current = hits.get(owner, set())
        for f, c, k in sorted(recorded_hits - current):
            failures.append(
                f"{owner}: grandfathered hit `{f} ← {c} ({k})` no longer exists — "
                f"delete it from the entry (the list only shrinks); if that empties "
                f"the entry, delete the entry"
            )
        if not recorded_hits:
            failures.append(f"{owner}: grandfather entry records no hits — delete it")
    return failures


def _synthetic_forwarded() -> dict:
    """An owner with `cfeat`; `comparator` enables it on a direct edge, and a
    second crate `forwarder` enables it only through its own feature table
    (`x = ["owner/cfeat"]`) over a normal edge that lists no features."""
    return {
        "packages": [
            {"name": "owner", "features": {"cfeat": []}, "dependencies": []},
            {
                "name": "comparator",
                "features": {},
                "dependencies": [{"name": "owner", "features": ["cfeat"], "kind": None}],
            },
            {
                "name": "forwarder",
                "features": {"x": ["owner/cfeat"]},
                "dependencies": [{"name": "owner", "features": [], "kind": None}],
            },
        ]
    }


def _synthetic_dual_edge_forward() -> dict:
    """`CF-F5`'s shape: `fwd` depends on `owner` twice, a normal edge and a
    dev edge (the dev edge listed last, which is the order that hid the
    normal one), and forwards `owner/cfeat` from its own feature `x`.
    `tester` turns `x` on from a dev edge only."""
    return {
        "packages": [
            {"name": "owner", "features": {"cfeat": []}, "dependencies": []},
            {
                "name": "fwd",
                "features": {"x": ["owner/cfeat"]},
                "dependencies": [
                    {"name": "owner", "features": [], "kind": None},
                    {"name": "owner", "features": ["cfeat"], "kind": "dev"},
                ],
            },
            {
                "name": "tester",
                "features": {},
                "dependencies": [{"name": "fwd", "features": ["x"], "kind": "dev"}],
            },
        ]
    }


def _synthetic_self_edge() -> dict:
    """One crate whose only feature is enabled by its own dev-dependency on itself."""
    return {
        "packages": [
            {
                "name": "owner",
                "features": {"cfeat": []},
                "dependencies": [{"name": "owner", "features": ["cfeat"], "kind": "dev"}],
            }
        ]
    }


def _synthetic(
    owner_features: dict[str, list[str]],
    edges: dict[str, list[tuple[str, list[str]]]],
) -> dict:
    """A `cargo metadata --no-deps` document with one owner and the named consumers."""
    packages = [
        {"name": "owner", "features": owner_features, "dependencies": []},
    ]
    for consumer, deps in edges.items():
        packages.append(
            {
                "name": consumer,
                "features": {},
                "dependencies": [
                    {"name": dep, "features": feats, "kind": None} for dep, feats in deps
                ],
            }
        )
    return {"packages": packages}


def selftest() -> int:
    """Pin the consumer-owned limb on synthetic metadata: it must go red for
    each of the four ways the construction can rot, and green for the one
    shape it exists to allow."""
    reg = {("owner", "cfeat"): ("comparator", "a parity-only column")}
    cases = [
        (
            "sole enabler present: green",
            _synthetic({"cfeat": [], "default": []}, {"comparator": [("owner", ["cfeat"])]}),
            [],
        ),
        (
            "consumer retired: the feature outlived it",
            _synthetic({"cfeat": []}, {"unrelated": [("owner", [])]}),
            ["is no longer a workspace member"],
        ),
        (
            "second consumer took a dependency",
            _synthetic(
                {"cfeat": []},
                {"comparator": [("owner", ["cfeat"])], "wallet": [("owner", ["cfeat"])]},
            ),
            ["a second consumer has taken a dependency"],
        ),
        (
            "declared, no enabler",
            _synthetic({"cfeat": []}, {"comparator": [("owner", [])]}),
            ["no crate enables it"],
        ),
        (
            "owner enables it from default",
            _synthetic({"cfeat": [], "default": ["cfeat"]}, {"comparator": [("owner", ["cfeat"])]}),
            ["never from the owner's own feature table"],
        ),
        (
            "feature deleted, row kept",
            _synthetic({}, {"comparator": [("owner", [])]}),
            ["does not declare"],
        ),
    ]
    exhaustive_cases = [
        (
            "governed owner, every feature categorized: green",
            _synthetic({"cfeat": [], "default": []}, {"comparator": [("owner", ["cfeat"])]}),
            frozenset({"owner"}),
            [],
        ),
        (
            "unregistered feature with two enablers — the uncovered door",
            _synthetic(
                {"cfeat": [], "stray": []},
                {"comparator": [("owner", ["cfeat"])], "wallet": [("owner", ["stray"])]},
            ),
            frozenset({"owner"}),
            ["no registry names"],
        ),
        (
            "governed owner missing from the workspace",
            _synthetic({"cfeat": []}, {"comparator": [("owner", ["cfeat"])]}),
            frozenset({"owner", "vanished"}),
            ["not a workspace member"],
        ),
    ]
    trigger_cases = [
        (
            "ungoverned crate meets the trigger: red",
            _synthetic({"cfeat": []}, {"comparator": [("owner", ["cfeat"])]}),
            frozenset(),
            {},
            ["trigger for joining"],
        ),
        (
            "governed crate meets the trigger: green",
            _synthetic({"cfeat": []}, {"comparator": [("owner", ["cfeat"])]}),
            frozenset({"owner"}),
            {},
            [],
        ),
        (
            "grandfathered exact hit meets the trigger: green",
            _synthetic({"cfeat": []}, {"comparator": [("owner", ["cfeat"])]}),
            frozenset(),
            {"owner": ("note", frozenset({("cfeat", "comparator", "normal")}))},
            [],
        ),
        (
            "grandfather hit gone (no enabler left): red, delete the hit",
            _synthetic({"cfeat": []}, {"comparator": [("owner", [])]}),
            frozenset(),
            {"owner": ("note", frozenset({("cfeat", "comparator", "normal")}))},
            ["no longer exists"],
        ),
        (
            "new enabler on a grandfathered crate: red (owner-keyed exemption would hide it)",
            _synthetic(
                {"cfeat": []},
                {"comparator": [("owner", ["cfeat"])], "wallet": [("owner", ["cfeat"])]},
            ),
            frozenset(),
            {"owner": ("note", frozenset({("cfeat", "comparator", "normal")}))},
            ["new cross-crate enablement"],
        ),
        (
            "new feature on a grandfathered crate: red",
            _synthetic(
                {"cfeat": [], "other": []},
                {"comparator": [("owner", ["cfeat", "other"])]},
            ),
            frozenset(),
            {"owner": ("note", frozenset({("cfeat", "comparator", "normal")}))},
            ["new cross-crate enablement"],
        ),
        (
            "recorded hit vanished while a different hit remains: red (stale substitution)",
            _synthetic({"cfeat": []}, {"wallet": [("owner", ["cfeat"])]}),
            frozenset(),
            {"owner": ("note", frozenset({("cfeat", "comparator", "normal")}))},
            ["no longer exists", "new cross-crate enablement"],
        ),
        (
            "grandfathered and governed at once: red",
            _synthetic({"cfeat": []}, {"comparator": [("owner", ["cfeat"])]}),
            frozenset({"owner"}),
            {"owner": ("note", frozenset({("cfeat", "comparator", "normal")}))},
            ["delete its grandfather entry"],
        ),
        (
            "a crate's dev-edge on itself crosses no boundary: green",
            _synthetic_self_edge(),
            frozenset(),
            {},
            [],
        ),
        (
            "forwarded feature (`consumer.features.x = [\"owner/cfeat\"]`) is the trigger too: red",
            _synthetic_forwarded(),
            frozenset(),
            {},
            ["trigger for joining"],
        ),
    ]
    # Forwarding through the consumer's own feature table must count as an
    # enablement for the sole-enabler and the test-only limbs as well.
    fwd = _synthetic_forwarded()
    fwd_owned = check_consumer_owned(fwd, {("owner", "cfeat"): ("comparator", "why")})
    if not any("second consumer" in f for f in fwd_owned):
        bad_pre = [f"forwarded second consumer not seen by the sole-enabler check: {fwd_owned!r}"]
    else:
        bad_pre = []
    fwd_en = enablements(fwd)
    if ("owner", "cfeat", "forwarder", "normal", "feature:x") not in fwd_en:
        bad_pre.append(f"enablements() did not record the forwarded activation: {fwd_en!r}")
    # CF-F5: a forward is recorded on every edge its alias names.
    dual = _synthetic_dual_edge_forward()
    dual_en = enablements(dual)
    for kind in ("normal", "dev"):
        if ("owner", "cfeat", "fwd", kind, "feature:x") not in dual_en:
            bad_pre.append(
                f"enablements() did not record the dual-edge forward on its {kind} edge: {dual_en!r}"
            )
    test_only_cases = [
        (
            "dev edge only: green",
            {"packages": [
                {"name": "owner", "features": {"cfeat": []}, "dependencies": []},
                {"name": "t", "features": {}, "dependencies": [
                    {"name": "owner", "features": ["cfeat"], "kind": "dev"}]}]},
            {("owner", "cfeat"): "is test-only"},
            [],
        ),
        (
            "normal edge: red",
            _synthetic({"cfeat": []}, {"shipper": [("owner", ["cfeat"])]}),
            {("owner", "cfeat"): "is test-only"},
            ["on a normal dependency edge"],
        ),
        (
            "dual-edge forward from an ordinary feature: red (green before CF-F5)",
            _synthetic_dual_edge_forward(),
            {("owner", "cfeat"): "is test-only"},
            ["by forwarding (`feature:x`) over a normal"],
        ),
        (
            "dual-edge forward from a TEST_ONLY feature: green",
            _synthetic_dual_edge_forward(),
            {("owner", "cfeat"): "is test-only", ("fwd", "x"): "is test-only too"},
            [],
        ),
        (
            "only a TEST_ONLY feature's normal-edge forward enables it: green",
            {"packages": [
                {"name": "owner", "features": {"cfeat": []}, "dependencies": []},
                {"name": "fwd", "features": {"x": ["owner/cfeat"]}, "dependencies": [
                    {"name": "owner", "features": [], "kind": None}]},
                {"name": "tester", "features": {}, "dependencies": [
                    {"name": "fwd", "features": ["x"], "kind": "dev"}]}]},
            {("owner", "cfeat"): "is test-only", ("fwd", "x"): "is test-only too"},
            [],
        ),
        (
            "no dev edge enables it: red",
            _synthetic({"cfeat": []}, {"unrelated": [("owner", [])]}),
            {("owner", "cfeat"): "is test-only"},
            ["no dev-dependency edge enables it"],
        ),
        (
            "the owner's own feature enables it: red",
            {"packages": [
                {"name": "owner", "features": {"cfeat": [], "default": ["cfeat"]}, "dependencies": []},
                {"name": "t", "features": {}, "dependencies": [
                    {"name": "owner", "features": ["cfeat"], "kind": "dev"}]}]},
            {("owner", "cfeat"): "is test-only"},
            ["intra-crate enablement"],
        ),
    ]
    bad: list[str] = list(bad_pre)
    for label, meta, registry, want in test_only_cases:
        got = check_test_only(meta, registry)
        if not want and got:
            bad.append(f"{label}: expected green, got {got!r}")
        for needle in want:
            if not any(needle in f for f in got):
                bad.append(f"{label}: expected a failure containing {needle!r}, got {got!r}")
    for label, meta, governed, grand, want in trigger_cases:
        got = check_trigger(meta, governed, grand)
        if not want and got:
            bad.append(f"{label}: expected green, got {got!r}")
        for needle in want:
            if not any(needle in f for f in got):
                bad.append(f"{label}: expected a failure containing {needle!r}, got {got!r}")
    for label, meta, governed, want in exhaustive_cases:
        got = check_exhaustive(meta, governed, {}, reg, {})
        if not want and got:
            bad.append(f"{label}: expected green, got {got!r}")
        for needle in want:
            if not any(needle in f for f in got):
                bad.append(f"{label}: expected a failure containing {needle!r}, got {got!r}")
    double = check_exhaustive(
        _synthetic({"cfeat": []}, {"comparator": [("owner", ["cfeat"])]}),
        frozenset({"owner"}),
        {("owner", "cfeat"): "x"},
        reg,
    )
    if not any("registered in 2 categories" in f for f in double):
        bad.append(f"double registration: expected a failure, got {double!r}")
    for label, meta, want in cases:
        got = check_consumer_owned(meta, reg)
        if not want and got:
            bad.append(f"{label}: expected green, got {got!r}")
        for needle in want:
            if not any(needle in f for f in got):
                bad.append(f"{label}: expected a failure containing {needle!r}, got {got!r}")

    if bad:
        print("consumer-owned feature selftest FAILED:\n", file=sys.stderr)
        for b in bad:
            print(f"  - {b}", file=sys.stderr)
        return 1
    print(
        f"feature-gate selftest: {len(cases)} consumer-owned cases + "
        f"{len(exhaustive_cases) + 1} exhaustiveness cases + "
        f"{len(trigger_cases)} trigger cases + {len(test_only_cases)} test-only cases held"
    )
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()

    meta = cargo_metadata()
    packages = {p["name"]: p for p in meta["packages"]}
    all_enablements = enablements(meta)

    failures: list[str] = check_consumer_owned(meta, CONSUMER_OWNED)
    failures += check_exhaustive(meta, GOVERNED_OWNERS, TEST_ONLY, CONSUMER_OWNED, PERMANENT)
    failures += check_trigger(meta, GOVERNED_OWNERS, MET_TRIGGER_UNGOVERNED_AT_REGISTRATION)

    failures += check_test_only(meta, TEST_ONLY, all_enablements)

    if failures:
        print("Test-only feature gate FAILED:\n", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1

    checked = ", ".join(f"{o}/{f}" for o, f in sorted(TEST_ONLY))
    owned = ", ".join(f"{o}/{f}→{e}" for (o, f), (e, _) in sorted(CONSUMER_OWNED.items()))
    print(
        f"Test-only feature gate OK: {checked} (dev-dependency edges only); "
        f"consumer-owned: {owned or 'none registered (selftest is the subject)'}; "
        f"governed feature tables exhaustively categorized: {', '.join(sorted(GOVERNED_OWNERS))}; "
        f"trigger met and grandfathered (shrink-only): "
        f"{len(MET_TRIGGER_UNGOVERNED_AT_REGISTRATION)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
