#!/usr/bin/env bash
#
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
#
# Fork-site gate (SECRET_STORAGE.md §15; Crypto Audit's review of
# shekyl-locked-pages, A3).
#
# The locked arena is wiped in a forked child (MADV_WIPEONFORK on Linux,
# INHERIT_ZERO on FreeBSD) or not mapped there at all (VM_INHERIT_NONE on
# macOS). A child that reads an arena handle sees zeros, and all-zero bytes
# need not be a valid value of the handle's type. So code that runs in a
# forked child, a `pre_exec` closure or the child side of a raw `fork`, must
# exec or exit without touching a handle.
#
# This gate lists every such site in first-party code. docs/ci/fork-sites.tsv
# names each file, its number of sites, and why its child touches no handle.
# The gate fails on a site in a file the inventory does not name, on a count
# that differs from the row's, and on a row whose file has no site left.
#
# What is a site:
#   * a `pre_exec` call, as a method (`.pre_exec(`) or through its path
#     (`CommandExt::pre_exec(`), not a definition (`fn pre_exec(`);
#   * a raw fork: `fork(` or `vfork(` called as a free function or through a
#     path (`libc::fork()`, `nix::unistd::fork()`), not a method (`.fork()`,
#     the chain store's fork view) and not a definition (`fn fork(`);
#   * `forkpty` and `daemon` through their crate paths (`libc::`,
#     `nix::unistd::`, `nix::pty::`): each returns in a child that runs on.
#     A bare `daemon(` is not read, since first-party code calls functions
#     of that name (`Plan::daemon(`).
# A line whose code starts with `//` is prose, not a site.
#
# Rule 47: the corpus is the Rust sources git tracks under rust/, asserted
# non-empty, and the sites found must reach FLOOR, so a pattern that stops
# matching cannot pass on a tree it no longer sees. `--selftest` plants each
# kind of site and each kind of non-site and checks the patterns read them.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

INVENTORY="docs/ci/fork-sites.tsv"
# The sites in the tree when the gate was written (12 `pre_exec` calls, no
# raw fork). Raise it with the inventory; never lower it to pass.
FLOOR=12

PRE_EXEC='(^|[^[:alnum:]_])pre_exec\s*\('
FORK='(^|[^.[:alnum:]_])v?fork\s*\(|(libc|nix::unistd|nix::pty)::(forkpty|daemon)\s*\('
NOT_A_SITE='^[^:]*:[0-9]+:\s*//|fn\s+(v?fork|pre_exec)\s*\('

if ! command -v rg >/dev/null 2>&1; then
  echo "FAIL: ripgrep (rg) is required by this gate and is not installed." >&2
  exit 1
fi

# The sites in the given files, as `path:line:text`, prose dropped. rg's
# status is read unpiped (rule 46): 1 is no match, 2 or more is an error.
sites() {
  local raw status
  set +e
  raw="$(rg -n --no-heading --with-filename -e "$PRE_EXEC" -e "$FORK" -- "$@")"
  status=$?
  set -e
  if [ "$status" -ge 2 ]; then
    echo "FAIL: ripgrep errored (exit ${status}) while scanning." >&2
    return 2
  fi
  printf '%s\n' "$raw" | grep -E -v "$NOT_A_SITE" | grep -v '^$' || true
}

selftest() {
  local dir
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' RETURN
  cat >"$dir/sites.rs" <<'RS'
        cmd.pre_exec(move || stdio_only.apply());
    let pid = libc::fork();
    match nix::unistd::fork() {
    let pid = unsafe { vfork() };
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || Ok(()));
    let pid = libc::forkpty(&mut leader, ptr::null_mut(), ptr::null(), ptr::null());
    if libc::daemon(0, 0) != 0 {
RS
  cat >"$dir/not_sites.rs" <<'RS'
        if chain.fork().pops() > reach {
    fn fork(&self) -> Fork;
    pub const fn fork(&self) -> Fork {
    // tokio's command keeps the std command's `pre_exec` hook.
    /// `fork()` and the header reads answer from one snapshot
    let forked = chain.forked_at(3);
    let plan = Plan::daemon(3);
    fn pre_exec<F>(&mut self, f: F) -> &mut Self
RS
  local found missed
  found="$(sites "$dir/sites.rs" | wc -l)" || return 1
  missed="$(sites "$dir/not_sites.rs")" || return 1
  if [ "$found" -ne 7 ]; then
    echo "FAIL (selftest): read ${found} of the 7 planted sites." >&2
    sites "$dir/sites.rs" >&2 || true
    return 1
  fi
  if [ -n "$missed" ]; then
    echo "FAIL (selftest): read a non-site as a site:" >&2
    echo "$missed" >&2
    return 1
  fi
  echo "fork-site gate selftest: 7 planted sites read, 8 non-sites passed over"
}

if [ "${1:-}" = "--selftest" ]; then
  selftest
  exit $?
fi

mapfile -d '' CORPUS < <(git ls-files -z -- 'rust/**/*.rs')
if [ "${#CORPUS[@]}" -eq 0 ]; then
  echo "FAIL: git tracks no Rust sources under rust/." >&2
  exit 1
fi
if [ ! -f "$INVENTORY" ]; then
  echo "FAIL: ${INVENTORY} is missing." >&2
  exit 1
fi

FOUND="$(sites "${CORPUS[@]}")" || exit 1

declare -A COUNT=()
TOTAL=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  path="${line%%:*}"
  COUNT["$path"]=$(( ${COUNT["$path"]:-0} + 1 ))
  TOTAL=$((TOTAL + 1))
done <<<"$FOUND"

declare -A LISTED=()
ROWS=0
FAILED=0
while IFS=$'\t' read -r path want reason; do
  case "$path" in ''|'#'*) continue ;; esac
  ROWS=$((ROWS + 1))
  if [ -z "$reason" ] || ! [[ "$want" =~ ^[1-9][0-9]*$ ]]; then
    echo "FAIL: ${INVENTORY}: the row for ${path} needs a count of sites and a reason." >&2
    FAILED=1
    continue
  fi
  LISTED["$path"]=1
  have="${COUNT["$path"]:-0}"
  if [ "$have" -ne "$want" ]; then
    echo "FAIL: ${path} has ${have} fork or pre_exec site(s); ${INVENTORY} says ${want}." >&2
    FAILED=1
  fi
done <"$INVENTORY"

for path in "${!COUNT[@]}"; do
  if [ -z "${LISTED["$path"]:-}" ]; then
    echo "FAIL: ${path} runs code in a forked child, and ${INVENTORY} has no row for it:" >&2
    printf '%s\n' "$FOUND" | grep -F "${path}:" >&2 || true
    echo "  Add a row: the file, its number of sites, and why its child touches no" >&2
    echo "  locked-arena handle before it execs or exits (SECRET_STORAGE.md §15)." >&2
    FAILED=1
  fi
done

if [ "$ROWS" -eq 0 ]; then
  echo "FAIL: ${INVENTORY} has no rows." >&2
  FAILED=1
fi
if [ "$TOTAL" -lt "$FLOOR" ]; then
  echo "FAIL: ${TOTAL} fork or pre_exec site(s) found, below the floor of ${FLOOR}." >&2
  echo "      A pattern that stopped matching passes a tree it no longer sees." >&2
  FAILED=1
fi

if [ "$FAILED" -ne 0 ]; then
  exit 1
fi
echo "fork-site gate: ${TOTAL} site(s) in ${ROWS} file(s), each with its reason (${#CORPUS[@]} tracked sources scanned; floor ${FLOOR})"
