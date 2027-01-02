// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Stake workflow — archival persona secrets and bond/claim/drain assembly.
//!
//! Message handlers are split by family; the actor core keeps secrets (rule 36)
//! behind `pub(crate)` fields reachable only inside this tree.
//!
//! # Re-checking the `#[allow(dead_code)]` markers in this tree
//!
//! Each marker carries its own trailing reason naming the consumer that retires
//! it (CL-6). Those reasons are prose and can go stale silently — 32 of them did,
//! and one was misread as evidence that a *sender* had not landed when it was
//! describing a consumer that had. So the authority is the compiler, not the
//! comments, and checking it takes three steps in this order:
//!
//! 1. **Strip every `#[allow(dead_code)]`** under `engine/stake_engine/`. This
//!    step is not optional and is the whole procedure: while a marker is in
//!    place it suppresses exactly the warning that would prove it stale, so
//!    running clippy first proves nothing.
//! 2. `cargo clippy -p shekyl-engine-core --all-targets -- -D warnings`, and
//!    `cargo clippy -p shekyl-engine-core -- -D warnings` for the lib-only view.
//!    Both must be run: the second strips test readers, so an item alive only
//!    under `cfg(test)` shows up there and nowhere else.
//! 3. **Restore only the sites clippy named**, and no others.
//!
//! `#[expect(dead_code)]` would do step 1–3 automatically, since it fails the
//! build the moment an item becomes used. It cannot be used for the markers in
//! this tree: their items *are* read by this crate's tests, so the expectation
//! is fulfilled without `cfg(test)` and unfulfilled with it, and CI builds
//! `--all-targets`. Observed as `this lint expectation is unfulfilled` on all
//! six clippy lanes. Prefer `expect` for any *new* marker whose item is unused
//! in every configuration.
//!
//! | Module | Role |
//! |--------|------|
//! | [`types`] | Domain values, errors, spawn args |
//! | [`helpers`] | Shared funding/vout prep, P-secrets, entry-gap draw |
//! | [`bond_post_assemble`] | Shared prove/sign/encode tail for JoinMarket and Release |
//! | [`actor`] | `StakeEngine` struct, spawn, inherent methods, Actor |
//! | [`persona`] | Mint / begin and end serving / identity |
//! | [`open_stake`] | A stake from its request to its funding: gather, fund, confirm, cancel, withdraw, stop |
//! | [`bond`] | AssembleBond (credit policy + identity-key slot) |
//! | [`release`] | AssembleRelease (debit policy + `bond_spend_sk` slot) |
//! | [`drain`] | AssembleDrain shell |
//! | [`claim`] | AssembleEmissionClaim |
//! | [`scan`] | ScanStep |
//! | [`serve_set_source`] | Serve-set derivation from the connected bond record (SH-2) |
//! | [`retire`] | Retire / project-id |
//! | [`handle`] | `StakeEngineHandle` |
//!
//! Call sites keep `crate::engine::stake_engine::{…}`.

// S6 / DQ3 — the session RNG self-cert grader (`shekyl-standoff` `conformance`)
// is gated to **`x86_64` exactly** (the guard below is `target_arch = "x86_64"`,
// matching the `x86_64`-only CI conformance lane and the standoff conformance
// lane it mirrors): its goodness-of-fit is float, which is not bit-identical
// across architectures, and `x86_64` is the only target the diagnostic is built
// and run on. Rather than silently compile the self-cert out on a non-`x86_64`
// target (which would let a `--features conformance` diagnostic build report
// "conformance passed" when the grade never ran — false assurance), fail the
// build loudly: a diagnostic build that cannot run the diagnostic must say so at
// compile time, not pretend success at runtime. With this guard, `conformance`
// implies `x86_64`, so the self-cert call sites need only `cfg(feature)`.
// Single copy at the module root — not re-pasted into helpers/types/actor.
#[cfg(all(feature = "conformance", not(target_arch = "x86_64")))]
compile_error!(
    "the StakeEngine session RNG self-cert grader (shekyl-standoff `conformance`) \
     is `x86_64`-only — its float goodness-of-fit is not bit-identical across \
     architectures. Build the `conformance` feature on `x86_64` (where the CI \
     conformance lane runs); do not enable it on other targets (including 32-bit \
     x86)."
);

mod actor;
pub(crate) mod body_store_actor;
mod bond;
mod bond_post_assemble;
mod claim;
pub(crate) mod departure_ledger;
mod drain;
pub(crate) mod fill;
mod handle;
mod helpers;
mod open_stake;
mod owner;
mod owner_carry;
mod owner_claims;
mod owner_funding;
pub(crate) mod owner_host;
mod owner_open;
mod persona;
mod proving;
mod retire;
mod scan;
pub(crate) mod serve_set_source;
mod stake_funding;
// SH-2b-2: the serving host's lifecycle — the §10.9-independent launch, the
// refresh cadence, and the ordered teardown. Lives under `stake_engine/`
// because the host's identity and its serve-set both come from persona state,
// and because `engine/mod.rs` sits at its decomposition ceiling.
mod release;
pub(crate) mod serving;
mod types;

#[cfg(test)]
mod owner_claim_tests;
#[cfg(test)]
mod owner_send_tests;
#[cfg(test)]
mod owner_step_time_tests;
#[cfg(test)]
pub(crate) mod owner_test_world;
#[cfg(test)]
pub(crate) mod receipt_test_fixtures;
#[cfg(test)]
pub(crate) mod test_fixtures;

#[cfg(test)]
#[path = "stake_engine_tests.rs"]
mod tests;

// The out-of-module surface: exactly what `crate::engine::…` consumes. Message
// types whose only sender is a sibling handler are NOT re-exported — those
// import from the sibling directly (`handle.rs` does), so this list stays a
// true statement about the workflow's boundary rather than a mirror of every
// item the split happened to produce. Nothing here carries
// `#[allow(unused_imports)]`: a re-export that stops being consumed must fail
// rule 45's `-D warnings` gate, which is the only thing that keeps the
// statement true as handlers come and go.
// The open path derives ids via the cache-first identity-only route
// (`derive_archival_p_identity_pk`); the remaining in-crate consumers of this
// re-export are the arm-#3 fire harness (production-compiled `__test_helpers`)
// and the bond-watch producer tests. It is gated on exactly those two
// configurations, so a build with neither does not carry an import nothing
// reads, and the gate above still fires if both consumers go.
#[cfg(any(test, feature = "test-helpers"))]
pub(crate) use actor::persona_canonical_id;
pub(crate) use bond::{AssembleBond, AssembledBondPost};
#[cfg(test)]
pub(crate) use claim::AssembleEmissionClaimKeyed;
pub(crate) use claim::{AssembleEmissionClaim, AssembledEmissionClaim};
pub(crate) use handle::{collapse_send_error, OwnerAskError, StakeEngineHandle};
pub(crate) use helpers::{
    construct_hedged_vouts, prepare_funding_inputs, split_across_minimum_outputs, ConstructedVouts,
    UniformSpend,
};
pub use open_stake::{GatherWait, OpenStakeError};
pub(crate) use open_stake::{OpenStakePhase, StakeProgress};

// `derive_funding_key_image` crosses the boundary for exactly one consumer,
// `pscan/arm1_fire.rs`, which carries this same gate — so the re-export states
// the harness-only reach rather than advertising a production one.
#[cfg(all(feature = "test-helpers", not(test)))]
pub(crate) use helpers::derive_funding_key_image;

// The claim orchestrator asks the stake actor for its claim.
pub(crate) use actor::StakeEngine;

// `derive_p_source_secrets_bundle` has no *code* consumer outside this
// module: it is a path engine doc comments link to, and `unused_imports`
// does not count intra-doc links. `expect` rather than `allow` so the
// exemption retires itself: the day it gains a real caller the attribute
// becomes an unfulfilled expectation and fails the build until someone
// deletes it. The `cfg_attr` is load-bearing: the in-tree suite reaches this
// module with `use super::*`, and a glob import marks every re-export used,
// so `cfg(test)` compilations can never report it. Stating the exemption for
// `not(test)` only keeps it exactly as wide as the target that can actually
// observe it.
#[cfg_attr(
    not(test),
    expect(
        unused_imports,
        reason = "rustdoc intra-doc link target; no code consumer outside this module"
    )
)]
pub(crate) use helpers::derive_p_source_secrets_bundle;
#[cfg(test)]
pub(crate) use owner_claims::CLAIM_FAULT_ALARM_THRESHOLD;
pub(crate) use release::{
    AssembleRelease, AssembledReleasePost, ReleaseOutputsHash, ReleaseRecordState,
};
pub(crate) use types::{
    PSlot, ReleaseNotReady, ServingNow, StakeEngineError, ARCHIVAL_PERSONA_LOOKAHEAD,
    ARCHIVAL_PERSONA_PROBE_WINDOW,
};
