# prism-ct-barrier in the monero-oxide fork: provenance

This crate is a copy of shekyl-prism's `prism-ct-barrier`, carried in this fork's crypto tree beside
`helioselene` so that helioselene's carry masks can pass through it (shekyl-core `CRYPTO_AUDIT.md`,
CA-2). Its design document is `AUDIT.md`, unchanged from shekyl-prism; this note records where the
copy came from and how it is kept honest.

## Source

- shekyl-prism (`https://github.com/Shekyl-Foundation/shekyl-prism`), path `prism-ct-barrier/`, at
  commit `9c6f8c68ca595ac57c5ddf0fff13bf5d5bf78355` (2026-11-25), the last commit touching the
  crate on shekyl-prism `dev` when copied (2026-11-29). `PRISM_COMMIT` holds it.
- Copied unchanged, each SHA-256 recorded in `PRISM_FILES.sha256` from `git show <commit>:<path>`:
  - `src/lib.rs` (shekyl-prism `prism-ct-barrier/src/lib.rs`)
  - `AUDIT.md` (shekyl-prism `prism-ct-barrier/AUDIT.md`)
  - `LICENSE` (shekyl-prism's root `LICENSE`, BSD-3-Clause: the crate's licence, carried with it
    because this repository's own licence is MIT)
- Written here, not copied:
  - `Cargo.toml`. shekyl-prism's inherits its package fields from that workspace. They are written
    out here: the same name, version, description, licence and `[lints.rust] unsafe_code = "deny"`;
    `rust-version = "1.94"`, shekyl-core's pinned toolchain, on which the assembly check below was
    run, in place of shekyl-prism's 1.97.1; `publish = false`.
  - `rustfmt.toml`, so that this repository's two-space `rustfmt` style leaves the copied source as
    shekyl-prism formats it.
  - `check-provenance.sh`, `check-prism-source.sh` and `check-asm.sh`, below.

## The checks

- **`check-provenance.sh`** verifies that the three copied files still match the recorded hashes,
  and that exactly those three are recorded. It needs nothing but the copy, so it runs anywhere,
  but it compares the copy with hashes kept beside it: an edit that also updates the hashes, or a
  copy taken from the wrong commit, passes it.
- **`check-prism-source.sh PRISM_GIT_DIR`** closes that gap. It compares each copied file, byte for
  byte, with shekyl-prism's own file at `PRISM_COMMIT`, in a shekyl-prism checkout it is given.
  CI fetches shekyl-prism for this check alone (`.github/workflows/prism-ct-barrier.yml`); no build
  fetches it, and nothing in a build depends on it.
- Drift between this fork and shekyl-core's mirror of it is caught by shekyl-core's content
  manifest (`rust/shekyl-oxide/CRYPTO_CONTENT_MANIFEST.sha256`).
- **`check-asm.sh TOOLCHAIN`** is `AUDIT.md`'s review-checklist item "template still emits no
  instruction on each supported arch", on a named toolchain, for x86_64 and aarch64. It compiles a
  probe calling the barrier and requires, in the release assembly, that every inline-asm block holds
  only the comment template, that each probe reaches the barrier, and that a masked select through
  `mask_from_bit` has no conditional branch. `AUDIT.md` requires it on every toolchain bump. CI runs
  it on shekyl-core's shipped toolchain, named in the workflow, whenever the crate or this
  repository's `rust-toolchain.toml` changes; shekyl-core runs it whenever its own
  `rust/rust-toolchain.toml` changes.

`AUDIT.md`'s checks 1 to 3 name shekyl-prism's scripts and fixtures (`check_ct_shift.py`, the QEMU
trace, the Valgrind probe of the reducer); they describe the barrier's audit in shekyl-prism and are
not re-run here. A consumer in this tree is checked on the compiled artifact by its own gate: for
helioselene, shekyl-core's shipped-binary branch gate and Memcheck probe (CA-2).

## The `unsafe` block

The crate root denies `unsafe_code`. The one `unsafe` block, in `value_barrier_u64`, carries the
only `#[allow(unsafe_code)]` and a `SAFETY` comment; `AUDIT.md` audits it. That is the shape the
estate's lint rule allows (a reviewed, scoped block, never a crate-level allow).

## Changing it

The copy is not edited here. A change is made in shekyl-prism, re-audited there, and copied again
with a new `PRISM_COMMIT` and new hashes. Only x86_64 and aarch64 are audited; any other target is a
`compile_error!`.

## Its long-term home

This is a temporary arrangement: no git dependency on shekyl-prism (which would put a prism fetch
into every build) and no crates.io publish (no public API or supply-chain surface for it). The
crate's single long-term home is settled in shekyl-core's first-party round.
