#!/usr/bin/env bash
#
# Copyright (c) 2026, The Shekyl Foundation
# All rights reserved.
# BSD-3-Clause
#
# Fork-site gate (SECRET_STORAGE.md §15).
#
# The locked arena is wiped in a forked child (MADV_WIPEONFORK on Linux,
# INHERIT_ZERO on FreeBSD) or not mapped there at all (VM_INHERIT_NONE on
# macOS). A child that reads an arena handle sees zeros, and all-zero bytes
# need not be a valid value of the handle's type. So code that runs in a
# forked child must exec or exit without touching a handle.
#
# What a site is lives in the three lists below. The scanner and the
# self-test both walk those lists, so a new child call is one name, not a
# new spelling of the pattern.
#
#   * BARE_CALLS — the name is not a Shekyl word. A bare call (`forkpty()`)
#     is a site, and so is a path through a SYSTEM_CRATE (`libc::fork()`).
#     `.fork()` is the chain store's fork view. `fn fork(` is a definition.
#   * COLLIDING_CALLS — `daemon` and `clone` are Shekyl words. A site is a
#     path through a SYSTEM_CRATE (`libc::daemon()`, `nix::sched::clone()`),
#     or a bare call in a file that imports that path
#     (`use libc::daemon;` then `daemon(0, 0)`). `Plan::daemon(` and
#     `.clone()` are not sites.
#   * pre_exec — a call, as a method (`.pre_exec(`) or through its path
#     (`CommandExt::pre_exec(`), not a definition (`fn pre_exec(`).
#
# docs/ci/fork-sites.tsv names each file, its number of sites, and why its
# child touches no handle. The gate fails on a site in a file the inventory
# does not name, on a count that differs from the row's, and on a row whose
# file has no site left.
#
# A line whose code starts with `//` is prose, not a site.
#
# Rule 47: the corpus is the Rust sources git tracks under rust/, asserted
# non-empty, and the sites found must reach FLOOR, so a pattern that stops
# matching cannot pass on a tree it no longer sees. `--selftest` plants
# every name, bare and through `libc::`, and plants the collisions that
# must not be sites.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

INVENTORY="docs/ci/fork-sites.tsv"
# The sites in the tree when the gate was written (12 `pre_exec` calls, no
# raw child call). Raise it with the inventory; never lower it to pass.
FLOOR=12

# A bare call of one of these runs in a child. The name is not a Shekyl word.
BARE_CALLS=(fork vfork forkpty posix_spawn posix_spawnp rfork pdfork)
# A call of one of these runs in a child, and the name is also a Shekyl word.
COLLIDING_CALLS=(daemon clone)
# A path-qualified call may start at one of these.
SYSTEM_CRATES=(libc 'nix::unistd' 'nix::pty' 'nix::sched')

join_alt() {
  local IFS='|'
  printf '%s' "$*"
}

BARE_ALT="$(join_alt "${BARE_CALLS[@]}")"
COLLIDE_ALT="$(join_alt "${COLLIDING_CALLS[@]}")"
ALL_ALT="$(join_alt "${BARE_CALLS[@]}" "${COLLIDING_CALLS[@]}")"
CRATE_ALT="$(join_alt "${SYSTEM_CRATES[@]}")"

# A bare call is not a method (`.name(`) and not a path (`::name(`).
BARE_RE='(^|[^[:alnum:]_.:])('"${BARE_ALT}"')\s*\('
# A path through a system crate, for every child-call name.
PATH_RE='(^|[^[:alnum:]_])('"${CRATE_ALT}"')::('"${ALL_ALT}"')\s*\('
PRE_EXEC_RE='(^|[^[:alnum:]_])pre_exec\s*\('
# A definition is not a call. `pub const fn fork(` still contains `fn fork(`.
DEF_RE='fn\s+('"${ALL_ALT}"'|pre_exec)\s*\('
COMMENT_RE='^[^:]*:[0-9]+:\s*//'

if ! command -v rg >/dev/null 2>&1; then
  echo "FAIL: ripgrep (rg) is required by this gate and is not installed." >&2
  exit 1
fi

# rg's status is read unpiped (rule 46): 1 is no match, 2 or more is an error.
rg_lines() {
  local raw status
  set +e
  raw="$(rg -n --no-heading --with-filename "$@")"
  status=$?
  set -e
  if [ "$status" -ge 2 ]; then
    echo "FAIL: ripgrep errored (exit ${status}) while scanning." >&2
    return 2
  fi
  printf '%s\n' "$raw"
}

rg_files() {
  local raw status
  set +e
  raw="$(rg -l -U "$@")"
  status=$?
  set -e
  if [ "$status" -ge 2 ]; then
    echo "FAIL: ripgrep errored (exit ${status}) while scanning." >&2
    return 2
  fi
  printf '%s\n' "$raw"
}

# Drop prose and definitions. An empty stream stays empty.
keep_calls() {
  grep -E -v "$COMMENT_RE" | grep -E -v "$DEF_RE" | grep -v '^$' || true
}

# The sites in the given files, as `path:line:text`.
sites() {
  local direct line name files path bare
  direct="$(rg_lines -e "$BARE_RE" -e "$PATH_RE" -e "$PRE_EXEC_RE" -- "$@")" || return 2
  declare -A SEEN=()
  emit() {
    [ -z "$1" ] && return 0
    if [ -z "${SEEN[$1]:-}" ]; then
      SEEN[$1]=1
      printf '%s\n' "$1"
    fi
  }
  while IFS= read -r line; do
    emit "$line"
  done < <(printf '%s\n' "$direct" | keep_calls)

  # A colliding name, called bare, only in a file that imports it from a
  # system crate. `Plan::daemon(` is a path, so the bare pattern skips it.
  for name in "${COLLIDING_CALLS[@]}"; do
    local one block
    one='^[[:space:]]*use[[:space:]]+('"${CRATE_ALT}"')::'"${name}"'[[:space:]]*(;|as[[:space:]])'
    block='use[[:space:]]+('"${CRATE_ALT}"')::\{[^}]*\b'"${name}"'\b'
    files="$(rg_files -e "$one" -e "$block" -- "$@")" || return 2
    while IFS= read -r path; do
      [ -z "$path" ] && continue
      bare="$(rg_lines -e '(^|[^[:alnum:]_.:])'"${name}"'\s*\(' -- "$path")" || return 2
      while IFS= read -r line; do
        emit "$line"
      done < <(printf '%s\n' "$bare" | keep_calls)
    done <<<"$files"
  done
}

selftest() {
  local dir n=0 name
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' RETURN
  : >"$dir/sites.rs"
  add() {
    printf '    %s\n' "$1" >>"$dir/sites.rs"
    n=$((n + 1))
  }
  for name in "${BARE_CALLS[@]}"; do
    add "${name}();"
    add "libc::${name}();"
  done
  add 'cmd.pre_exec(move || ());'
  add 'CommandExt::pre_exec(&mut cmd, move || Ok(()));'
  for name in "${COLLIDING_CALLS[@]}"; do
    add "libc::${name}();"
    add "nix::unistd::${name}();"
  done
  # Bare calls count here because the file imports them. `Plan::daemon(`
  # and `.clone()` in the same file must not.
  cat >"$dir/import.rs" <<'RS'
use libc::daemon;
use nix::sched::{
    clone,
};
fn main() {
    daemon(0, 0);
    clone(0);
    Plan::daemon(3);
    let copied = value.clone();
}
RS
  n=$((n + 2))
  cat >"$dir/not_sites.rs" <<'RS'
        if chain.fork().pops() > reach {
    fn fork(&self) -> Fork {}
    pub const fn fork(&self) -> Fork {}
    // tokio's command keeps the std command's `pre_exec` hook.
    /// `fork()` and the header reads answer from one snapshot
    let plan = Plan::daemon(3);
    fn daemon(dir: &Path) -> i32 { 0 }
    fn pre_exec<F>(&mut self, f: F) -> &mut Self {}
    let copied = value.clone();
    daemon(0, 0);
    clone(0);
    fn clone(&self) -> Self { Self }
RS
  local found missed
  found="$(sites "$dir/sites.rs" "$dir/import.rs" | wc -l)" || return 1
  missed="$(sites "$dir/not_sites.rs")" || return 1
  if [ "$found" -ne "$n" ]; then
    echo "FAIL (selftest): read ${found} of the ${n} planted sites." >&2
    sites "$dir/sites.rs" "$dir/import.rs" >&2 || true
    return 1
  fi
  if [ -n "$missed" ]; then
    echo "FAIL (selftest): read a non-site as a site:" >&2
    printf '%s\n' "$missed" >&2
    return 1
  fi
  echo "fork-site gate selftest: ${n} planted sites read, the collisions passed over"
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
