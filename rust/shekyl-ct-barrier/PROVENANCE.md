# shekyl-ct-barrier: provenance

- **Origin.** shekyl-prism, `prism-ct-barrier/` at commit `9c6f8c68ca595ac57c5ddf0fff13bf5d5bf78355`
  (2026-11-25). Its `LICENSE` is shekyl-prism's, unchanged (BSD-3-Clause, the Shekyl Foundation).
- **The one edit (2026-11-29).** The crate-name references became neutral: the `compile_error!` text in
  `src/lib.rs`, and the title and the scope line of `AUDIT.md`. `AUDIT.md`'s history records it. No
  code changed.
- **Canonical here.** From this crate's first commit in shekyl-core, `src/lib.rs`, `AUDIT.md` and
  `LICENSE` are the canonical bytes (Rick's brief of 2026-11-29). Another Shekyl repository that needs
  the barrier carries those three files as a hash-checked copy: copied verbatim, never edited there, and
  checked against `COPY_MANIFEST` by the same tool that checks the estate rules
  (`scripts/ci/check_estate_manifest.py --set ct-barrier`). Its own `Cargo.toml` stays local.
- **Design document.** `AUDIT.md`, with this note.
- **Checks here.**
  - The unit test runs in the workspace test run.
  - `check-asm.sh` is `AUDIT.md`'s checklist item "the template emits no instruction", on the pinned
    toolchain for x86_64 and aarch64. CI runs it whenever this crate or `rust/rust-toolchain.toml`
    changes.
  - `check_estate_manifest.py` holds `COPY_MANIFEST` to the three files.
