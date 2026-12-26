# Compiling, debugging and testing efficiently

This document describes ways of compiling and testing Shekyl efficiently. The
intended audience is developers. Before reading it, consult "Compiling Shekyl
from source" in the main README.md.

Everything Shekyl ships is Rust: the workspace under `rust/`. `cargo xtask
build`, run from `rust/`, runs the one cargo invocation that builds this
host's binaries (`rust/xtask/matrix.toml`) and stages them in `build/bin/`. The tree holds no first-party C or C++
(`scripts/ci/check_no_first_party_c.py`). The canonical PQC format is
documented in `docs/POST_QUANTUM_CRYPTOGRAPHY.md`.

## Rust Reproducible Builds

Reproducibility of the shipped binaries is essential for release
verification.

### Requirements

- **x86_64 host only.** Rust does not produce bit-identical output across CPU architectures (see Monero #9801). Release artifacts must be built on x86_64 Linux. ARM64, RISC-V, and other architectures may produce functionally correct binaries but they will not match the deterministic reference hash.
- **Pinned toolchain and lockfile.** The workspace uses `Cargo.lock` to pin
  dependency versions. All `cargo build` invocations in CI and `cargo xtask`
  pass `--locked` to enforce reproducibility.
- **Stable Rust.** The workspace targets stable Rust (currently 1.94.0+). Nightly features are not used.

### Verifying determinism locally

CI's determinism check (`.github/workflows/rust-audit-test.yml`) builds the
daemon twice and compares the hashes:

```bash
cd rust
cargo build --locked --release -p shekyld
sha256sum target/release/shekyld
cargo clean -p shekyld --release
cargo build --locked --release -p shekyld
sha256sum target/release/shekyld
# Both hashes must match
```

### Guix integration

Guix gained improved Rust packaging support in 2025 with Cargo.lock lockfile importing. The `guix-rustup` third-party channel provides access to pinned stable Rust toolchains. Full Guix reproducible release integration is tracked as a Phase 1a.2 deliverable. Until Guix integration is validated, release builds use the CI determinism check (build twice, diff hashes) as the reproducibility gate.

## Basic compilation

`cargo xtask build`, run from `rust/`, is the release build for this machine.
It stages the binaries in `build/bin/`; `--out <dir>` names another directory.
`cargo xtask plan --native` prints the command and builds nothing. The version placeholders stay written out, because a plan does not read the tag.

When iterating on one crate, `cargo build -p <crate>` and `cargo test -p
<crate>` from `rust/` are faster. A plain `cargo build` carries no release
identity, so its binaries report `3.1.0-unknown`.

## Testing

The tests are cargo's. From `rust/`:

```bash
cargo test --workspace --exclude shekyl-randomx-differential
```

`shekyl-randomx-differential` compares the Rust RandomX verifier with the C
reference and needs the reference built first; its own workflow
(`.github/workflows/randomx-v2-differential.yml`) is the gate. The tests
that run against a live regtest daemon are `#[ignore]`d and armed by
`scripts/ci/run_live_daemon_gates.sh`. `tests/` at the top of the tree holds
only the build-target refusal test and the stressnet harness (`tests/README.md`).

PQC changes should come with: Rust unit tests in `rust/shekyl-crypto-pq`;
transaction serialization tests for the PQ transaction format; wallet sign
and consensus verify integration tests; malformed signature and
malformed-length rejection tests; and encoded-size regression checks for
mempool and RPC consumers.

### A test that reads the log

A test that asserts what its code logs takes its capture from
`shekyl-test-log`, a `[dev-dependencies]` entry:

- `capture(level)` and `logged(level, f)` are the text the test's thread logs;
- `scoped(subscriber)` or `with(subscriber, f)` scope a subscriber of the
  test's own;
- `with_subscriber(subscriber, future)` scopes one that must ride the
  future, so whichever thread polls it has the subscriber.

The test does not call `tracing::subscriber::set_default` or `with_default`
itself, and it does not rebuild the callsite cache.
`scripts/ci/check_test_log_scope.py` holds that.

The reason is the cache. `tracing` caches each log line's interest for the
whole process. While one dispatcher is registered, the interest is worked
out from the default of whichever thread reaches the line first. A sibling
test in the same binary, with no subscriber of its own, can reach the line
first and cache it as never, and the capture then sees nothing: the test
fails, or a test asserting that a line is absent passes for the wrong
reason. `shekyl-test-log` keeps a second dispatcher registered while the
capture lives. That dispatcher enables nothing and reports its level as
off, so the interest is worked out over both and the process-wide level
ceiling stays the capture's own.

The crate's own tests each force the race: another thread reaches the line
first, and the capture must still see it. Each is the only test in its
binary, so no other test's dispatcher can stand in for the second one.

A test binary that installs one process-wide subscriber
(`set_global_default` or `try_init`) does not use the crate. That is one
dispatcher, and a thread with no subscriber of its own falls through to
it, so the line is not cached as never. Those binaries are the ones whose
lines are emitted on another thread: a worker, or an actor runtime. A
thread-local capture does not see them. The capture is the thread's: a
current-thread runtime's tasks are captured, and a multi-thread runtime's
workers are not.

## Running a source build with Tor

A release archive carries the pinned Tor bundle in `tor/` beside the
binaries. A source build does not, so a `shekyld` you compiled starts
clearnet-only and warns that no Tor was found. To give it one, stage the
pinned bundle into the build's `bin/tor/`:

```bash
# x86_64 Linux; use aarch64-linux-gnu on an arm64 host.
python3 scripts/release/tor_bundle.py stage --host x86_64-linux-gnu \
  --sources ~/.cache/shekyl-tor --dest build/bin/tor --licenses build/bin/tor-licenses
```

`stage` downloads the tarball named in `config/tor_pins.json` if
`--sources` does not hold it, refuses it unless its SHA-256 is the pinned
one, and extracts only the files the pin lists. The daemon then finds
`tor/tor` beside itself.

`--tor-file /path/to/tor` (or `tor-file` in the configuration file) names
where the daemon looks; nothing is read from the environment. It does not
relax what it checks. The path must name the `tor` inside a directory
that holds **exactly** the pinned files:

- **Pointing it at a full extracted Expert Bundle is refused.** That
  directory also holds `pluggable_transports/`, and the daemon refuses a
  tor directory with anything in it that is not pinned. The loader is
  pointed at that directory, so anything in it could be loaded. Stage the
  bundle as above and point the variable at the staged `tor`.
- A distribution's `tor` (`/usr/bin/tor`) is refused: it is a different
  build and its directory is not the bundle.
- There is no `PATH` lookup.

The managed tor is started with an empty environment plus, on Linux,
`LD_LIBRARY_PATH` set to its own directory. A variable exported in your
shell does not reach it.

To run without Tor on purpose, pass `--tor off`. The lifecycle tests take
any tor through `SHEKYL_TEST_TOR_BINARY`, which bypasses the pin and exists
only in test builds.

The managed tor is pinned for Linux (x86_64, aarch64), Windows (x86_64) and
macOS (x86_64, aarch64); `config/tor_pins.json` is the list. The Tor Project
publishes no Expert Bundle for FreeBSD or riscv64 Linux. FreeBSD runs the tor
its packages install (`pkg install tor`), checked before every launch
(`docs/design/TOR_BUNDLE_DISTRIBUTION.md` TB-14). riscv64 Linux has none: the
daemon says so at start. Run your own Tor there and set `tor = operator` with
`tor-socks`, and `tor-onion` with `tor-onion-listen` for inbound.

On FreeBSD the lifecycle tests take `SHEKYL_TEST_TOR_BINARY` through that
check rather than around it, so the tor they name must pass it: a root-owned
tor of the floor release or later, with the `pow` module.

## Seed node build (lean daemon)

`cargo xtask build` passes no `-march`, so what it builds runs on any x86_64
host regardless of CPU generation (no AVX/SSE4.x required).

```bash
cd rust && cargo xtask build
```

The resulting binary is at `build/bin/shekyld`.

The binary needs no shared library beyond the C runtime.

See `shekyl-dev/docs/SEED_NODE_DEPLOYMENT.md` for full deployment instructions.

## Testnet build command cookbook

Keep a dedicated output directory for testnet.

### 1) Build and stage the binaries

```bash
cd rust && cargo xtask build --out ../build/testnet-release/bin
```

### 2) Straight from cargo, without the staging copy

```bash
cd rust && cargo build --release -p shekyld -p shekyl-cli -p shekyl-wallet-rpc
```

The binaries are in `rust/target/release/`, and report `3.1.0-unknown`.

### 3) Fast recovery from a stale build

```bash
rm -rf build/testnet-release
cd rust && cargo clean && cargo xtask build --out ../build/testnet-release/bin
```

### 4) Testnet launch sanity command (runtime, not build)

```bash
./build/testnet-release/bin/shekyld --network testnet --data-dir /var/lib/shekyl-testnet
```
