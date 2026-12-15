#!/usr/bin/env bash
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Build the cargo-checkct (BINSEC) container and lay out the verification
# workspaces for CA-1 (docs/design/CRYPTO_AUDIT.md §1). Everything lands
# under .build/ beside this script; nothing outside the repository is
# touched, and the container runs as the invoking user.
#
# Workspaces (each a cargo-checkct workspace with its own lockfile):
#   fe25519        rust/shekyl-ed25519's FieldElement on fiat-crypto (drivers/fe25519.rs)
#   fe25519-noslp  the same, x86_64 only, with SLP vectorisation off (see README)
#   (subject and subject-noslp, crypto-bigint 0.5.5's cb055 and the field on it,
#   dfg050, are retired since 2026-12-04: crypto-bigint 0.5 left the tree. Their
#   records stay in results/; see README, "Retired drivers".)
#   helio          helioselene (rust/shekyl-helioselene, first-party since 2026-11-29)
#   fpprobe        CA-3's probe: can BINSEC model FN-DSA's SSE2 floating point?
#   fips204-tag    CA-3: fips204's coefficient helpers at tag v0.5.0 (the control)
#   fips204-fix    the same driver on the release rust/Cargo.toml pins, which
#                  must be secure
#   ctl75, ctl76   crypto-bigint =0.7.5 / =0.7.6 with drivers/ctl.rs (controls)
#   ctlpre         upstream's own checkct driver against the crypto-bigint tree
#                  just before the 0.7.6 constant-time fixes (#1358's parent)
#
# Usage:  ./setup.sh            # build image, clone pins, create workspaces
#         CHECKCT_NIGHTLY=nightly-2025-12-04 ./setup.sh   # pin another nightly
#         CHECKCT_ONLY="fips204-tag fips204-fix" ./setup.sh   # only these workspaces
#
# The nightly override installs that toolchain into .build/rustup-home with
# rust-src and the bare-metal targets; run.sh then passes the same home.
set -euo pipefail

CHECKCT_REPO=https://github.com/Ledger-Donjon/cargo-checkct
CHECKCT_COMMIT=85271e5ce9eab9ba895c62c8b5d4129810a635a0
CRYPTO_BIGINT_REPO=https://github.com/RustCrypto/crypto-bigint
# Parent of the merge of RustCrypto/crypto-bigint#1358 (the first 0.7.6
# constant-time fix); #1360 follows it. Upstream found this tree leaky.
CRYPTO_BIGINT_PREFIX=eeaabbe
# The revision of upstream's own checkct driver (checkct/driver/src/driver.rs)
# that the ctlpre workspace runs against the pre-fix tree. Pinned so a fresh
# setup tests the same entrypoints the records name.
CRYPTO_BIGINT_DRIVER_REV=f8d9dfcc06c9cc2b69890fed5d2cabad44d3d1d0
# fips204 for CA-3's helper row. One clone of upstream serves the control and
# the subject. The control is tag v0.5.0, at this commit. The subject is the
# tag of the version rust/Cargo.toml pins, which the crypto-closure record
# holds from crates.io, at the commit that crates.io package names in its
# .cargo_vcs_info.json (FIPS204_RELEASE; a pin move updates it).
FIPS204_REPO=https://github.com/integritychain/fips204
FIPS204_TAG=66129c49273f3daa1338f9634acdf84ee8d1faf8
FIPS204_RELEASE=b7d86472455be1cd6209fc4f403f8690e1c38225
IMAGE=shekyl-checkct:85271e5

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
BUILD=$HERE/.build
mkdir -p "$BUILD"

# A cached clone follows the repository this script records: its origin is
# set to the recorded URL before any fetch, so a URL change here (fips204's
# move from the retired fork to upstream) reaches an existing .build too.
clone_from() {
    local url=$1 dir=$2
    if [ -d "$dir/.git" ]; then
        git -C "$dir" remote set-url origin "$url"
    else
        git clone -q "$url" "$dir"
    fi
}

# ---- tools -----------------------------------------------------------------
clone_from "$CHECKCT_REPO" "$BUILD/cargo-checkct"
git -C "$BUILD/cargo-checkct" checkout -q "$CHECKCT_COMMIT"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -t "$IMAGE" -f "$BUILD/cargo-checkct/Containerfile" "$BUILD/cargo-checkct"
fi

clone_from "$CRYPTO_BIGINT_REPO" "$BUILD/crypto-bigint"
git -C "$BUILD/crypto-bigint" cat-file -e "$CRYPTO_BIGINT_DRIVER_REV^{commit}" \
    || git -C "$BUILD/crypto-bigint" fetch -q origin "$CRYPTO_BIGINT_DRIVER_REV"
if [ ! -d "$BUILD/cb-pre" ]; then
    git -C "$BUILD/crypto-bigint" worktree add -q "$BUILD/cb-pre" "$CRYPTO_BIGINT_PREFIX"
fi

# ---- container wrapper ------------------------------------------------------
# The repository is mounted at /repo so path dependencies resolve the same
# way inside and outside the container.
DOCKER_ENV=(-e HOME=/tmp/h -e CARGO_HOME=/repo/docs/formal/checkct/.build/cargo-home)
if [ -n "${CHECKCT_NIGHTLY:-}" ]; then
    DOCKER_ENV+=(-e RUSTUP_HOME=/repo/docs/formal/checkct/.build/rustup-home)
fi
inctr() {
    docker run --rm -u "$(id -u):$(id -g)" "${DOCKER_ENV[@]}" \
        -v "$REPO:/repo" -w /repo/docs/formal/checkct/.build "$IMAGE" bash -c "$*"
}

if [ -n "${CHECKCT_NIGHTLY:-}" ]; then
    # With RUSTUP_HOME redirected, rustup installs the toolchain and then
    # exits 1 because it cannot place proxies in CARGO_HOME ("rustup is not
    # installed at ..."). The install itself succeeds, so the exit is
    # tolerated and the toolchain is asserted by running it (rule 47).
    inctr "rustup toolchain install $CHECKCT_NIGHTLY --profile minimal -c rust-src \
        -t riscv32imac-unknown-none-elf -t thumbv7em-none-eabihf -t thumbv6m-none-eabi || true"
    inctr "rustup run $CHECKCT_NIGHTLY rustc -vV"
fi

# ---- workspaces -------------------------------------------------------------
RAND_CORE='rand_core = "0.10"
rand_core_09 = { package = "rand_core", version = "0.9" }
rand_core_06 = { package = "rand_core", version = "0.6" }'

# mkws NAME "TARGETS" "EXTRA_X86_RUSTFLAGS" PROFILE_PANIC DRIVER:DEPS ...
#   TARGETS            space-separated rustc targets
#   EXTRA_X86_RUSTFLAGS extra -C flags for x86_64 (e.g. no-vectorize-slp), or ""
#   PROFILE_PANIC      abort | immediate-abort
#   DRIVER:DEPS        driver crate name (drivers/<name>.rs) and its Cargo deps
mkws() {
    if [ -n "${CHECKCT_ONLY:-}" ] && [[ " $CHECKCT_ONLY " != *" $1 "* ]]; then return 0; fi
    local name=$1 targets=$2 x86extra=$3 panic=$4; shift 4
    local ws=$BUILD/$name
    rm -rf "$ws"
    mkdir -p "$ws/src"
    printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[workspace]\n' "$name" >"$ws/Cargo.toml"
    echo '#![no_std]' >"$ws/src/lib.rs"
    inctr "cargo checkct init -d /repo/docs/formal/checkct/.build/$name >/dev/null"
    rm -rf "$ws/checkct/driver"
    local members=()
    for spec in "$@"; do
        local drv=${spec%%:*} deps=${spec#*:}
        inctr "cargo checkct add -d /repo/docs/formal/checkct/.build/$name -n $drv >/dev/null"
        members+=("\"$drv\"")
        if [ "$drv" = ctlpre ]; then
            git -C "$BUILD/crypto-bigint" show "$CRYPTO_BIGINT_DRIVER_REV:checkct/driver/src/driver.rs" \
                >"$ws/checkct/$drv/src/driver.rs"
        else
            cp "$HERE/drivers/$drv.rs" "$ws/checkct/$drv/src/driver.rs"
        fi
        cat >"$ws/checkct/$drv/Cargo.toml" <<EOF
[package]
name = "$drv"
version = "0.0.0"
publish = false
edition = "2024"

[dependencies]
checkct_macros = { path = "../checkct_macros" }
$deps
$RAND_CORE
EOF
    done
    local list; list=$(IFS=,; echo "${members[*]}")
    {
        if [ "$panic" = immediate-abort ]; then echo 'cargo-features = ["panic-immediate-abort"]'; echo; fi
        echo '[workspace]'
        echo "members = [${list//,/, }]"
        echo 'resolver = "2"'
        echo
        echo '[profile.release]'
        echo 'debug = true'
        echo "panic = \"$panic\""
        # Parity with rust/Cargo.toml [profile.release]: the wallet is built
        # with overflow checks on, and the crypto crates at opt-level 3
        # (the release default here). No LTO and no target-cpu there either.
        echo 'overflow-checks = true'
    } >"$ws/checkct/Cargo.toml"
    local tlist; tlist=$(for t in $targets; do printf '"%s", ' "$t"; done)
    cat >"$ws/checkct/.cargo/config.toml" <<EOF
[build]
target = [${tlist%, }]

# Freestanding drivers linked by rust-lld; a static relocation model gives
# binsec absolute entrypoint addresses (cargo-checkct's template flags).
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "linker=rust-lld", "-C", "linker-flavor=ld.lld", "-C", "relocation-model=static"${x86extra}]

[unstable]
# shekyl-ed25519 enables curve25519-dalek/alloc, so alloc must come
# from build-std too; the drivers name a null allocator.
build-std = ["core", "alloc", "panic_abort"]
build-std-features = ["compiler-builtins-mem"]
EOF
    if [ -n "${CHECKCT_NIGHTLY:-}" ]; then
        sed -i "s/^channel = .*/channel = \"$CHECKCT_NIGHTLY\"/" "$ws/checkct/rust-toolchain.toml"
    fi
    # fips204 adds a path member after mkws and locks itself.
    if [ -z "${MKWS_SKIP_LOCK:-}" ]; then
        lock_ws "$name"
    fi
}

lock_ws() {
    if inctr "cd /repo/docs/formal/checkct/.build/$1/checkct && cargo generate-lockfile >/dev/null 2>&1"; then
        return 0
    fi
    lock_yanked "$1"
}

# A workspace that measures one exact release keeps measuring it after
# crates.io yanks it: crypto-bigint 0.7.5 and 0.7.6, the ctl75/ctl76
# controls, were yanked after the 2026-10-24 runs. The resolver refuses
# a yanked version in a requirement but keeps one a lock file already
# holds, so each exact pin is relaxed to its minor line, the lock is made,
# moved to the pinned release with `update --precise` (a nightly option),
# and the pin restored. `cargo metadata --locked` then proves the lock and
# the manifest agree; anything else stops setup.
lock_yanked() {
    local dir=/repo/docs/formal/checkct/.build/$1/checkct
    # A missing manifest list must not become grep's stdin: an unquoted
    # empty expansion makes grep wait on this script's input. Quote the
    # files, and keep grep's "no match" (exit 1) from aborting under
    # pipefail before the no-pin message below can run.
    local -a manifests=()
    local manifest pins="" name ver
    while IFS= read -r manifest; do
        [ -n "$manifest" ] || continue
        manifests+=("$manifest")
    done < <(ls "$BUILD/$1/checkct"/*/Cargo.toml 2>/dev/null | grep -v '/driver/' || true)
    if [ ${#manifests[@]} -gt 0 ]; then
        pins=$(grep -hoE '^[a-z0-9_-]+ = \{ version = "=[0-9.]+"' "${manifests[@]}" \
            | sed -E 's/^([a-z0-9_-]+) = \{ version = "=([0-9.]+)"/\1@\2/' \
            | sort -u || true)
    fi
    [ -n "$pins" ] || { echo "lock_ws $1: generate-lockfile failed and no exact pin to recover" >&2; return 1; }
    local f
    for f in "${manifests[@]}"; do cp "$f" "$f.pinned"; done
    local cmds="cd $dir && cargo generate-lockfile -q"
    local p
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        name=${p%@*}
        ver=${p#*@}
        sed -i -E "s/^${name} = \\{ version = \"=${ver}\"/${name} = { version = \"${ver%.*}\"/" \
            "${manifests[@]}"
        cmds+=" && cargo update -q -p ${name} --precise ${ver} -Zunstable-options"
    done <<EOF
$pins
EOF
    local rc=0
    inctr "$cmds" || rc=$?
    for f in "${manifests[@]}"; do mv "$f.pinned" "$f"; done
    [ "$rc" -eq 0 ] || { echo "lock_ws $1: could not lock $pins" >&2; return 1; }
    inctr "cd $dir && cargo metadata --locked --format-version 1 >/dev/null" \
        || { echo "lock_ws $1: the lock does not match the exact pins $pins" >&2; return 1; }
    echo "lock_ws $1: locked the yanked exact pin(s) $pins" >&2
}

FE25519='shekyl-ed25519 = { path = "/repo/rust/shekyl-ed25519", default-features = false }
ff = { version = "0.13", default-features = false, features = ["bits"] }
subtle = { version = "2", default-features = false }'
HELIO='helioselene = { package = "shekyl-helioselene", path = "/repo/rust/shekyl-helioselene", default-features = false }
ff = { version = "0.13", default-features = false, features = ["bits"] }
subtle = { version = "2", default-features = false }'

# Both fields read their secrets through shekyl-ct-barrier: helioselene's
# Helios and Selene fields, and shekyl-ed25519's Field25519, which runs on
# helioselene's fiat-crypto arithmetic. The barrier is audited for x86_64 and
# aarch64 only and refuses to build for any other target (since 2026-11-29),
# so the 32-bit stand-ins no longer compile the shipped code: fe25519 and
# helio are x86_64 alone; aarch64 is the dynamic test's.
mkws fe25519       "x86_64-unknown-linux-gnu" "" abort "fe25519:$FE25519"
mkws fe25519-noslp "x86_64-unknown-linux-gnu" ', "-C", "no-vectorize-slp"' abort "fe25519:$FE25519"
mkws helio         "x86_64-unknown-linux-gnu" "" abort "helio:$HELIO"
# CA-3 probe: SSE2 double-precision instructions on secret operands, x86_64
# only (the instructions are x86's). No dependency beyond the template's.
mkws fpprobe       "x86_64-unknown-linux-gnu" "" abort "fpprobe:"
# CA-3: the helpers are pub(crate), so each workspace compiles fips204's own
# helpers.rs, high_low.rs and types.rs, unchanged, as their own crate. The
# driver's crate root is the checkct harness, and `crate::` in those files
# would not name it. Q, D and ZETA are read from that revision's lib.rs.
fips204_pinned_version() {
    python3 - "$REPO" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1])
spec = tomllib.loads((root / "rust/Cargo.toml").read_text())["workspace"]["dependencies"].get("fips204")
pinned = re.fullmatch(r"=([0-9]+\.[0-9]+\.[0-9]+)", str(spec))
if not pinned:
    raise SystemExit(f"fips204: rust/Cargo.toml pins {spec!r}, not one exact version")
version = pinned.group(1)
record = tomllib.loads((root / "rust/.cargo/crypto-closure.toml").read_text())
got = [(e.get("version"), e.get("source")) for e in record.get("package", []) if e.get("name") == "fips204"]
if got != [(version, None)]:
    raise SystemExit(f"fips204: the crypto-closure record holds {got}, not {version} from crates.io")
print(version)
PY
}
fips204_wanted() {
    [ -z "${CHECKCT_ONLY:-}" ] || [[ " $CHECKCT_ONLY " == *" fips204-tag "* || " $CHECKCT_ONLY " == *" fips204-fix "* ]]
}
if fips204_wanted; then
    fips204_version=$(fips204_pinned_version)
    clone_from "$FIPS204_REPO" "$BUILD/fips204"
    while read -r name want; do
        git -C "$BUILD/fips204" fetch -q origin tag "$name"
        tag=$(git -C "$BUILD/fips204" rev-parse "$name^{commit}")
        if [ "$tag" != "$want" ]; then
            echo "fips204: tag $name is $tag; the recorded commit is $want" >&2
            exit 1
        fi
    done <<EOF_TAGS
v0.5.0 $FIPS204_TAG
v$fips204_version $FIPS204_RELEASE
EOF_TAGS
    FIPS204_FIX=$FIPS204_RELEASE
fi
fips204_ws() {
    local name=$1 rev=$2
    if [ -n "${CHECKCT_ONLY:-}" ] && [[ " $CHECKCT_ONLY " != *" $name "* ]]; then return 0; fi
    MKWS_SKIP_LOCK=1 mkws "$name" "x86_64-unknown-linux-gnu" "" abort 'fips204ct:fips204_coeff = { path = "../fips204_coeff" }'
    local coeff=$BUILD/$name/checkct/fips204_coeff
    mkdir -p "$coeff/src"
    git -C "$BUILD/fips204" archive "$rev" src/helpers.rs src/high_low.rs src/types.rs src/lib.rs Cargo.toml \
        | tar -x -C "$coeff"
    python3 - "$coeff" "$rev" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

coeff, rev = Path(sys.argv[1]), sys.argv[2]
lib = (coeff / "src/lib.rs").read_text()
constants = {}
for name, kind in (("Q", "i32"), ("ZETA", "i32"), ("D", "u32")):
    found = re.findall(rf"^const {name}: {kind} = ([0-9_]+);", lib, re.M)
    if len(found) != 1:
        raise SystemExit(f"fips204 {rev}: const {name} was found {len(found)} times")
    constants[name] = found[0]
zeroize = tomllib.loads((coeff / "Cargo.toml").read_text())["dependencies"]["zeroize"]
if not isinstance(zeroize, dict) or "version" not in zeroize:
    raise SystemExit(f"fips204 {rev}: zeroize is not a table with a version")
features = ", ".join(f'"{feature}"' for feature in zeroize.get("features", []))
default = "false" if zeroize.get("default-features") is False else "true"
(coeff / "Cargo.toml").write_text(
    "[package]\n"
    'name = "fips204_coeff"\n'
    'version = "0.0.0"\n'
    "publish = false\n"
    'edition = "2021"\n'
    "\n"
    "[dependencies]\n"
    f'zeroize = {{ version = "{zeroize["version"]}", default-features = {default}, features = [{features}] }}\n'
)
(coeff / "src/lib.rs").write_text(
    "#![no_std]\n"
    "// Generated by setup.sh from this revision of fips204. helpers.rs,\n"
    "// high_low.rs and types.rs are that revision's files, unchanged.\n"
    "// The functions with no caller here are the library's: their callers\n"
    "// live in modules this analysis crate does not compile.\n"
    "#![allow(dead_code, unused_imports, unused_macros)]\n"
    "\n"
    f"pub const Q: i32 = {constants['Q']};\n"
    f"pub const ZETA: i32 = {constants['ZETA']};\n"
    f"pub const D: u32 = {constants['D']};\n"
    "\n"
    "mod helpers;\n"
    "mod high_low;\n"
    "mod types;\n"
    "\n"
    "// `#[inline(always)]` puts the helper body in the driver's entrypoint.\n"
    "// The real items are `pub(crate)`, so this crate cannot re-export them.\n"
    "#[inline(always)]\n"
    "pub fn infinity_norm(coefficients: &[i32; 256]) -> i32 {\n"
    "    let w = [types::R(*coefficients)];\n"
    "    helpers::infinity_norm(&w)\n"
    "}\n"
    "#[inline(always)]\n"
    "pub fn decompose(gamma2: i32, coefficient: i32) -> (i32, i32) {\n"
    "    high_low::decompose(gamma2, coefficient)\n"
    "}\n"
    "#[inline(always)]\n"
    "pub fn make_hint(gamma2: i32, hint_offset: i32, coefficient: i32) -> bool {\n"
    "    high_low::make_hint(gamma2, hint_offset, coefficient)\n"
    "}\n"
)
PY
    python3 - "$BUILD/$name/checkct/Cargo.toml" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
text = path.read_text()
old = 'members = ["fips204ct"]'
new = 'members = ["fips204ct", "fips204_coeff"]'
if old not in text:
    raise SystemExit("fips204: the checkct workspace members were not where setup expects them")
path.write_text(text.replace(old, new, 1))
PY
    lock_ws "$name"
}
if fips204_wanted; then
    fips204_ws fips204-tag "$FIPS204_TAG"
    fips204_ws fips204-fix "$FIPS204_FIX"
fi
# Controls mirror upstream's checkct profile (panic-immediate-abort).
CTL_TARGETS="x86_64-unknown-linux-gnu thumbv6m-none-eabi riscv32imac-unknown-none-elf"
mkws ctl75  "$CTL_TARGETS" "" immediate-abort 'ctl:crypto-bigint = { version = "=0.7.5", default-features = false }'
mkws ctl76  "$CTL_TARGETS" "" immediate-abort 'ctl:crypto-bigint = { version = "=0.7.6", default-features = false }'
mkws ctlpre "$CTL_TARGETS thumbv7em-none-eabihf" "" immediate-abort \
    'ctlpre:crypto-bigint = { path = "/repo/docs/formal/checkct/.build/cb-pre", default-features = false }'

echo "setup complete: workspaces under $BUILD"
