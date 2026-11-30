#!/usr/bin/env bash
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# The barrier's assembly check (AUDIT.md, review checklist: "Template still
# emits no instruction on each supported arch") on a named toolchain, for both
# audited architectures.
#
# It compiles a probe crate that calls the barrier from three `#[no_mangle]`
# functions and reads the release assembly of each:
#   - every inline-asm block holds the comment template and no instruction;
#   - each probe holds at least one inline-asm block (the barrier was reached);
#   - the masked select through `mask_from_bit` has no conditional branch.
#
# This checks the barrier itself. Whether a consumer's compiled code is free of
# secret-dependent branches is the consumer's own gate, on its shipped binary.
#
# Usage: check-asm.sh TOOLCHAIN     e.g. check-asm.sh 1.94.0
# Needs the rust-std of x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu
# for that toolchain; a missing one fails, it is never skipped.
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: $0 TOOLCHAIN" >&2
  exit 2
fi
toolchain="$1"
crate_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/probe/src"
cat > "$work/probe/Cargo.toml" <<EOF
[package]
name = "ct-barrier-asm-probe"
version = "0.0.0"
edition = "2021"
publish = false

[lib]
path = "src/lib.rs"

[dependencies]
shekyl-ct-barrier = { path = "$crate_dir" }

[workspace]
EOF
cat > "$work/probe/src/lib.rs" <<'EOF'
#![no_std]

#[no_mangle]
pub extern "C" fn ct_barrier_probe_identity(x: u64) -> u64 {
    shekyl_ct_barrier::value_barrier_u64(x)
}

#[no_mangle]
pub extern "C" fn ct_barrier_probe_mask(bit: u64) -> u64 {
    shekyl_ct_barrier::mask_from_bit(bit)
}

#[no_mangle]
pub extern "C" fn ct_barrier_probe_select(bit: u64, x: u64, y: u64) -> u64 {
    let mask = shekyl_ct_barrier::mask_from_bit(bit);
    (x & mask) | (y & !mask)
}
EOF

echo "toolchain: $(rustc "+$toolchain" -V)"
status=0
for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
  if ! (cd "$work/probe" && CARGO_TARGET_DIR="$work/target" \
      cargo "+$toolchain" rustc --quiet --release --lib --target "$target" -- --emit asm); then
    echo "FAIL $target: the probe did not build (is the target's rust-std installed for $toolchain?)" >&2
    status=1
    continue
  fi
  asm_file="$(ls "$work/target/$target/release/deps/"ct_barrier_asm_probe-*.s)"
  if ! python3 - "$target" "$asm_file" <<'PY'
import re, sys

target, path = sys.argv[1], sys.argv[2]
lines = open(path).read().splitlines()
if target.startswith("x86_64"):
    app, noapp = "#APP", "#NO_APP"
    cond_branch = re.compile(r"^\s*j(?!mp\b)[a-z]+\b")
else:
    app, noapp = "//APP", "//NO_APP"
    cond_branch = re.compile(r"^\s*(b\.[a-z]+|cbn?z|tbn?z)\b")

def body(symbol):
    start = next((i for i, l in enumerate(lines) if l == symbol + ":"), None)
    if start is None:
        return None
    end = next(i for i in range(start, len(lines)) if lines[i].strip().startswith(".cfi_endproc") or lines[i].startswith(".Lfunc_end"))
    return lines[start + 1:end]

failed = False
for symbol in ("ct_barrier_probe_identity", "ct_barrier_probe_mask", "ct_barrier_probe_select"):
    b = body(symbol)
    if b is None:
        print(f"FAIL {target}: {symbol} is not in the assembly"); failed = True; continue
    blocks, inside = 0, False
    for l in b:
        s = l.strip()
        if s == app:
            inside, blocks = True, blocks + 1
        elif s == noapp:
            inside = False
        elif inside and s and not s.startswith(("/*", "#", "//")):
            # The template is printed in the target's comment syntax
            # (`# rax` on x86_64, `// x0` on aarch64); anything else is code.
            print(f"FAIL {target}: {symbol}: an instruction inside the barrier: {s}"); failed = True
    if blocks == 0:
        print(f"FAIL {target}: {symbol} holds no inline-asm block"); failed = True
    if symbol == "ct_barrier_probe_select":
        branches = [l.strip() for l in b if cond_branch.match(l)]
        if branches:
            print(f"FAIL {target}: {symbol} branches: {branches}"); failed = True
    instrs = [l.strip() for l in b if l.strip() and not l.strip().startswith((".", "#", "//", "/*")) and not l.strip().endswith(":")]
    print(f"{target} {symbol}: {blocks} barrier block(s), {len(instrs)} instruction(s): {'; '.join(instrs)}")
sys.exit(1 if failed else 0)
PY
  then
    status=1
  fi
done

if [ "$status" -eq 0 ]; then
  echo "OK: the barrier emits no instruction and the select through it does not branch, on both targets"
fi
exit "$status"
