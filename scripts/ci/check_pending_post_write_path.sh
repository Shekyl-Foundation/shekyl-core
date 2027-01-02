#!/usr/bin/env bash
#
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
#
# Pending-post single-write-path enforcement — WI-3 gate 11
# (`docs/design/ARCHIVAL_BOND_WI3_DISPATCH.md` §5 gate 11, the R2-2
# enforcement half).
#
# Gate 10's crash-atomicity argument (torn seal-vs-reservation states are
# unrepresentable) RESTS on `.wallet.pending` having exactly one write path
# and one payload kind. Without enforcement that absence-of-a-second-writer
# is held by reviewer discipline alone — the armed-gate-with-no-trigger
# position the F41 `const _` guard and the F25 enumeration were built to
# escape. This script is the trigger: "grep pending-post persistence" must
# collapse to the one choke point, the way "grep token construction"
# collapses to the disclosure choke.
#
# The pinned-in-advance choke names (fixed in the design doc before the
# driver existed — the token sole-origin shape):
#
#   1. `WalletFile::save_pending_posts` (`rust/shekyl-engine-file/src/handle.rs`)
#      is the sole writer of `.wallet.pending` and the sole
#      `encode_payload(PayloadKind::PendingPostBlockPostcard, ..)` site, and
#      `WalletFile::remove_pending_posts` its sole remover (the file exists
#      only while it holds a live entry; Rick, 2026-12-19).
#   2. The store the stake lifecycle's owner saves through — the production
#      `PendingSealStore` impl in
#      `rust/shekyl-engine-core/src/engine/pscan/pending_file.rs` — is the
#      sole production caller of that writer and that remover.
#
# The endings' file, `.wallet.outcomes`, is the other half of the same save
# and is pinned the same way.
#
# The read half (`STAKE_LIFECYCLE.md` §1, `SLO-2`): the pending file is
# decoded once, by the owner's module, in the wallet's open. Invariant 4
# pins every caller of the open, the decode, the read and the store by file
# and count; invariant 5 pins the decoded state's visibility.
#
# Escape hatch: a line carrying the marker `pending-post-write-allow` is
# exempt (for a genuinely-benign, reviewed use). The marker forces the
# exemption to be explicit and grep-able, per the reward-arith precedent.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

# Dependency precondition: rg is the load-bearing tool; a missing rg must be
# a loud failure, not a silently-green gate.
if ! command -v rg >/dev/null 2>&1; then
  echo "FAIL: ripgrep (rg) not found — the gate cannot enforce its contract" >&2
  exit 1
fi

FAIL=0

HANDLE="rust/shekyl-engine-file/src/handle.rs"
PAYLOAD="rust/shekyl-engine-file/src/payload.rs"
SEAL_STORE="rust/shekyl-engine-core/src/engine/pscan/pending_file.rs"

# Path-exact exemption regexes: the exemption filters below anchor an
# alternation of these paths as `^(<file>|<file>):`. The paths contain `.`
# (e.g. `handle.rs`), which is a regex wildcard — an unescaped `.` would let a
# look-alike path (`handleXrs`, a sibling under a similarly-named dir) be
# exempted by accident. Escape every `.` so only the exact pinned files match.
HANDLE_RE="${HANDLE//./\\.}"
PAYLOAD_RE="${PAYLOAD//./\\.}"
SEAL_STORE_RE="${SEAL_STORE//./\\.}"

# Guardrail: if a pinned choke file moved or was renamed, fail loudly rather
# than let the invariants below pass vacuously on zero hits.
for f in "$HANDLE" "$PAYLOAD" "$SEAL_STORE"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: $f not found — the pinned choke moved; update this gate, do not let it pass silently" >&2
    exit 1
  fi
done

# -- Invariant 1: sole encode site for the pending payload kind --------------
#
# `encode_payload(PayloadKind::PendingPostBlockPostcard, ..)` may appear only
# in the writer itself (handle.rs) and the payload codec's own in-file tests
# (payload.rs). A hit anywhere else is a second serialization path — exactly
# the split write gate 10's unrepresentability argument forbids.
ENCODE_PATTERN='encode_payload\(\s*PayloadKind::PendingPostBlockPostcard'
if ENCODE_STRAYS="$(rg -n "$ENCODE_PATTERN" rust/ --glob '*.rs' \
  | rg -v 'pending-post-write-allow' \
  | rg -v "^(${HANDLE_RE}|${PAYLOAD_RE}):")"; then
  echo "FAIL: PendingPostBlockPostcard encode site outside the pinned choke" >&2
  echo "  (sole encode site: WalletFile::save_pending_posts in $HANDLE)" >&2
  echo "$ENCODE_STRAYS" >&2
  FAIL=1
fi

# Positive control (guards the guard): the choke encode site must still
# exist under this exact spelling — a rename must fail here, not silently
# de-arm invariant 1.
if ! rg -q "$ENCODE_PATTERN" "$HANDLE"; then
  echo "FAIL: positive control — no PendingPostBlockPostcard encode site in $HANDLE" >&2
  echo "  (if save_pending_posts moved or the payload kind was renamed, update this gate)" >&2
  FAIL=1
fi

# -- Invariant 2: sole production caller of the writer -----------------------
#
# Each of the four methods may be called only in handle.rs (the definition
# and the file layer's own tests) and in the production `PendingSealStore`
# impl (pending_file.rs). A caller anywhere else is a second write path around
# the owner's store — the writer-discipline breach gate 11 exists to catch at
# commit time, not at audit time. A remover is a writer: a file removed
# outside the owner's saves loses what the owner has just sealed.
for METHOD in save_pending_posts remove_pending_posts \
  save_staking_outcomes remove_staking_outcomes; do
  CALLER_PATTERN="\\.${METHOD}\\("
  if CALLER_STRAYS="$(rg -n "$CALLER_PATTERN" rust/ --glob '*.rs' \
    | rg -v 'pending-post-write-allow' \
    | rg -v "^(${HANDLE_RE}|${SEAL_STORE_RE}):")"; then
    echo "FAIL: ${METHOD} caller outside the stake lifecycle owner's store" >&2
    echo "  (sole production caller: the PendingSealStore impl in $SEAL_STORE)" >&2
    echo "$CALLER_STRAYS" >&2
    FAIL=1
  fi

  # Positive control: the production delegation must exist.
  if ! rg -q "$CALLER_PATTERN" "$SEAL_STORE"; then
    echo "FAIL: positive control — no ${METHOD} delegation in $SEAL_STORE" >&2
    echo "  (if the production PendingSealStore impl moved, update this gate)" >&2
    FAIL=1
  fi
done

# -- Invariant 3: no raw write to the pending file ----------------------------
#
# The seal commits through `atomic_write_file(&self.pending_path, ..)` inside
# save_pending_posts — exactly once. Any other write against `pending_path`
# (a second atomic_write_file, an fs::write, a File::create) is a split write.
# The removal is `remove_sibling(&self.pending_path)`, exactly once too. The
# endings' file follows the same rule.
for TARGET in pending_path outcomes_path; do
  for CALL in atomic_write_file remove_sibling; do
    HITS="$(rg -c "${CALL}\\(&self\\.${TARGET}" "$HANDLE" || true)"
    if [[ "${HITS:-0}" -ne 1 ]]; then
      echo "FAIL: expected exactly one ${CALL}(&self.${TARGET}) in $HANDLE, found ${HITS:-0}" >&2
      FAIL=1
    fi
  done
done
RAW_WRITE_PATTERN='(fs::write|fs::remove_file|File::create|OpenOptions)[^\n]*(pending_path|outcomes_path)'
if RAW_WRITES="$(rg -n "$RAW_WRITE_PATTERN" rust/ --glob '*.rs' \
  | rg -v 'pending-post-write-allow')"; then
  echo "FAIL: raw write against pending_path or outcomes_path (bypasses the crash-atomic seal)" >&2
  echo "$RAW_WRITES" >&2
  FAIL=1
fi

# -- Invariant 4: who decodes the pending file --------------------------------
#
# `STAKE_LIFECYCLE.md` §1 (`SLO-2`, `SLO-Q2`; Rick, 2027-01-02): the pending
# file is decoded once, by the stake lifecycle owner's module, in the
# wallet's open (`stake_lifecycle/opened.rs`, `PendingAtOpen::read`). Every
# other reader takes that value, or the records the stake engine publishes
# from it. There is no second read and no list of exempt readers. The
# decode can be reached at four levels, and each is pinned by exact file
# and exact count, so a new caller fails here whichever level it enters at,
# and a renamed choke fails too (its pinned count is no longer found):
#
#   a. `WalletFile::open_pending_posts` and `open_staking_outcomes`, which
#      open the two files, and the two `from_postcard_bytes`, which decode
#      them: the store's module alone (`$SEAL_STORE`). The store's save
#      opens the endings' file, never the pending file, to write the
#      endings only when the disk's differ.
#   b. `open_pending_records`, the one read of the pending file: its
#      definition, and the owner's module (`$OPENED`).
#   c. `PendingAtOpen::read`, the owner's read: the wallet's open
#      (`$ASSEMBLE`), and the test fixture that reads the file as an open
#      would.
#   d. `WalletFilePendingSealStore::new`, which hands out the store: the
#      owner's save, and the test fixture. The store reads nothing back.
ASSEMBLE="rust/shekyl-engine-core/src/engine/lifecycle/assemble.rs"
OPENED="rust/shekyl-engine-core/src/engine/stake_lifecycle/opened.rs"
OWNER_WORLD="rust/shekyl-engine-core/src/engine/owner_world/engine.rs"
TEST_SUPPORT="rust/shekyl-engine-core/src/engine/test_support.rs"

# pin_callers <what> <pattern> <file:count>...: the pattern's hits under
# rust/, counted per file, are exactly the pinned ones.
pin_callers() {
  local what="$1" pattern="$2"
  shift 2
  local want got
  want="$(printf '%s\n' "$@" | sort)"
  got="$(rg -c "$pattern" rust/ --glob '*.rs' | sort || true)"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: ${what}: the callers are not the pinned ones" >&2
    echo "  (the pending file is decoded once, in the wallet's open; see Invariant 4)" >&2
    diff <(echo "$want") <(echo "$got") | sed 's/^</  pinned:/; s/^>/  found: /' | rg '^  (pinned|found)' >&2 || true
    FAIL=1
  fi
}

# a. The file's open: the definition's own tests in handle.rs, and the store.
pin_callers "WalletFile::open_pending_posts" '\.open_pending_posts\(' \
  "${SEAL_STORE}:1" "${HANDLE}:5"
pin_callers "WalletFile::open_staking_outcomes" '\.open_staking_outcomes\(' \
  "${SEAL_STORE}:1" "${HANDLE}:4"

# a. The decode: the record's own crate (its definition and round-trip
# tests), a test file that decodes bytes it has just encoded, and the store.
for DECODE in 'PendingPostBlock::from_postcard_bytes\(' 'StakingOutcomes::from_postcard_bytes\('; do
  if DECODE_STRAYS="$(rg -n "$DECODE" rust/ --glob '*.rs' \
    | rg -v "^(${SEAL_STORE_RE}|rust/shekyl-engine-state/src/pending_post_block/[a-z_]+\\.rs|rust/[a-z0-9_/-]+_tests\\.rs):")"; then
    echo "FAIL: a second decoder of the pending file (${DECODE})" >&2
    echo "  (sole production decoder: open_pending_records in $SEAL_STORE)" >&2
    echo "$DECODE_STRAYS" >&2
    FAIL=1
  fi
  if [[ "$(rg -c "$DECODE" "$SEAL_STORE" || true)" != 1 ]]; then
    echo "FAIL: positive control — expected exactly one ${DECODE} in $SEAL_STORE" >&2
    FAIL=1
  fi
done

# b. The one read: its definition, and the owner's module.
pin_callers "open_pending_records" '\bopen_pending_records\(' \
  "${SEAL_STORE}:1" "${OPENED}:1"

# c. The owner's read: the wallet's open, and the test fixture that reads
# the file as an open would.
pin_callers "PendingAtOpen::read" 'PendingAtOpen::read\(' \
  "${ASSEMBLE}:1" "${TEST_SUPPORT}:1"

# d. The store: the owner's save (owner_world/engine.rs), and the test
# fixture that edits the file as an earlier session would have left it.
pin_callers "WalletFilePendingSealStore::new" 'WalletFilePendingSealStore::new\(' \
  "${OWNER_WORLD}:1" "${TEST_SUPPORT}:1"

# -- Invariant 5: the decoded state stays the owner's -------------------------
#
# The owner decodes the record into `State`, which is declared visible to
# its own module only (`pub(super)` in a private submodule), so no module
# outside `stake_lifecycle` can name it: Rust refuses a wider re-export of
# it. The `compile_fail` doctest on `Lifecycle` shows another crate cannot;
# a doctest is another crate, so it cannot show the same of a module inside
# this one, and this pin does.
LIFECYCLE_DIR="rust/shekyl-engine-core/src/engine/stake_lifecycle"
if [[ "$(rg -c '^pub\(super\) struct State \{' "$LIFECYCLE_DIR/state.rs" || true)" != 1 ]]; then
  echo "FAIL: the owner's State is not declared \`pub(super) struct State\` in $LIFECYCLE_DIR/state.rs" >&2
  echo "  (its state is private to the stake_lifecycle module; SLO-Q2)" >&2
  FAIL=1
fi
if [[ "$(rg -c '^mod state;' "$LIFECYCLE_DIR/mod.rs" || true)" != 1 ]]; then
  echo "FAIL: \`mod state;\` is not a private submodule in $LIFECYCLE_DIR/mod.rs" >&2
  FAIL=1
fi
if [[ "$(rg -c '^mod stake_lifecycle;' rust/shekyl-engine-core/src/engine/mod.rs || true)" != 1 ]]; then
  echo "FAIL: \`mod stake_lifecycle;\` is not a private module of the engine" >&2
  FAIL=1
fi

exit "$FAIL"
