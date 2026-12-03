#!/usr/bin/env bash
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Build the line-table twin of a release host's binaries, for the shipped-binary branch gate
# (scripts/ci/ct_branch_gate.py; CRYPTO_AUDIT.md §2.2). The twin is the release recipe exactly:
# the environment and the cargo line `cargo xtask plan --host <host>` prints, run as printed, with
# one addition, `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only` (xtask refuses CARGO_PROFILE_* on
# its own runs, so the twin is built from the plan rather than through `xtask dist`). Line tables
# change the debug sections, not the code.
#
# Usage: ct_twin_build.sh HOST TARGET_DIR    (from the repository root; depends built for HOST)
# Prints the target directory holding release/ for the gate to read.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 HOST TARGET_DIR" >&2
  exit 2
fi
host="$1"
target_dir="$2"
plan="$(mktemp)"
trap 'rm -f "$plan"' EXIT

(cd rust && cargo xtask plan --host "$host") > "$plan"

cargo_line=""
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"
  case "$line" in
    "") ;;
    "unset "*) unset "${line#unset }" 2>/dev/null || true ;;
    "cargo "*) cargo_line="$line" ;;
    CARGO_TARGET_DIR=*) ;;  # the twin goes to its own directory
    [A-Za-z_]*=*) export "${line?}" ;;
    *) echo "ct_twin_build: unrecognised plan line: $line" >&2; exit 1 ;;
  esac
done < "$plan"

if [ -z "$cargo_line" ]; then
  echo "ct_twin_build: the plan printed no cargo line for $host" >&2
  exit 1
fi

export CARGO_TARGET_DIR="$target_dir"
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
echo "ct_twin_build: $cargo_line (CARGO_TARGET_DIR=$target_dir, line tables)"
# The plan's cargo line is a fixed argument list (`cargo build --locked --release --target T -p ...`).
# shellcheck disable=SC2086
(cd rust && $cargo_line)
