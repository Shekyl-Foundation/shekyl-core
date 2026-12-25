# Shekyl Installation Guide

This guide documents how to build and run Shekyl from source using the current repository build system.

It is intentionally Shekyl-native (binary names and commands), even where legacy docs still reference `monero*`.

---

## 1) What this guide covers

- Supported platforms and practical build targets.
- Required and optional dependencies.
- Build flows using `cargo xtask`, run from `rust/`.
- Shekyl binary names and first-run verification.
- Common pitfalls (submodules, older systems, RPC safety).

---

## 2) Supported platforms

### Documented by repository docs

The project README documents build/run guidance for:

- Linux and macOS
- Windows (MSYS2/MinGW)
- Raspberry Pi
- FreeBSD

A platform is supported only if CI or gitian builds it: Linux, macOS, Windows
and FreeBSD (Rick, 2026-11-17). OpenBSD, NetBSD, DragonFly BSD, illumos and
Solaris are not supported. The daemon names no arm for them, so a build for any
of them stops at the account walk's `compile_error!` in `shekyl-daemon-config`.
The daemon has no iOS or Android arm either: no CI or gitian job builds a node
for them.

### Supported storage

The wallet and the daemon keep their files on a local disk: a local NTFS
volume on Windows, a local disk on Unix (Rick, 2026-11-19). Network shares
are not a supported configuration.

- **The wallet**, on any other storage (a FAT32 or exFAT drive, a network
  share), still saves its files, but refuses to send or to stake: no save
  there is confirmed to survive a power cut, so the transaction it would
  need to remember could be lost after it left. The refusal is the
  wallet RPC code for the cause (`SAVE_DURABILITY_UNCONFIRMED`,
  `SAVE_ON_NETWORK_DRIVE`, and the others in `docs/api/wallet_rpc.yaml`),
  and its message says why and what to change.
- **The daemon**, on such storage, still starts. A file it replaces at
  start (its network marker, its rendezvous record, its console key, the
  service bundle) is written, but not confirmed to survive a power cut,
  and the daemon logs a warning naming the file, why, and the supported
  storage.

### Practical baseline

If you are starting fresh, prefer:

- Linux (Debian/Ubuntu/Fedora/Arch)
- macOS
- Windows via MSYS2

---

## 3) Dependencies

The dependency matrix is maintained in `README.md` and includes:

- the Rust toolchain `rust/rust-toolchain.toml` pins, with `cargo`;
- a C compiler for the crates whose build scripts compile C
  (no C or C++ library is linked from the system: no Boost, OpenSSL,
  libsodium or readline).

### Rust integration behavior

Every binary is Rust. `cargo xtask`, run from `rust/`, runs `cargo` for
the workspace, so a build needs the Rust toolchain:

```bash
curl https://sh.rustup.rs -sSf | sh
source "$HOME/.cargo/env"
```

### PQC and FCMP++ build note

Shekyl's rebooted chain design depends on Rust-based PQC and FCMP++ components.

Today:

- some Rust modules are optional at build time
- PQC implementation is still being completed
- FCMP++ Rust crates (`shekyl-fcmp`, `shekyl-address`) are required for
  consensus-valid builds

Target state for the rebooted mainnet:

- Rust toolchain will be a required dependency for consensus-valid builds
- node operators, wallet builders, and release builders should assume a
  Rust-enabled build is mandatory
- the canonical PQC design and transaction format are documented in
  `docs/POST_QUANTUM_CRYPTOGRAPHY.md`
- the FCMP++ design document will be published as `docs/FCMP_PLUS_PLUS.md`

---

## 4) Clone and prepare source

Clone recursively to include required submodules:

```bash
git clone --recursive <your-shekyl-repo-url>
cd shekyl-core
```

If already cloned without submodules:

```bash
git submodule update --init --force
```

---

## 5) Build on Linux/macOS

### Quick path (recommended)

From the repository root:

```bash
cd rust
cargo xtask build
```

This builds the release binaries for this machine and stages them in
`build/bin/`. `--out <dir>` names another directory. What cargo is given
for each host is data in `rust/xtask/matrix.toml`.

### Common commands

Run from `rust/`:

```bash
cargo xtask plan --native   # print the command; the version placeholders stay unfilled
cargo build -p <crate>      # a debug build of one crate
cargo test --workspace --exclude shekyl-randomx-differential
```

A plain `cargo build` is for development. It carries no release identity,
so its binaries report `3.1.0-unknown`, and it has none of the host's
hardening flags.

---

## 6) Build on Windows (MSYS2/MinGW)

Open MSYS2 MinGW shell and install toolchain + dependencies (64-bit example):

```bash
pacman -Syu
pacman -S mingw-w64-x86_64-toolchain mingw-w64-x86_64-rustup git
```

Then:

```bash
git clone --recursive <your-shekyl-repo-url>
cd shekyl-core
rustup set default-host x86_64-pc-windows-gnu  # on Windows rustup otherwise picks MSVC
rustup toolchain install "$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust/rust-toolchain.toml)" --profile minimal
cd rust && cargo xtask build
```

> **Shekyl is 64-bit only.** 32-bit build targets
> (`release-static-win32`, `release-static-linux-i686`, and the
> corresponding `depends`
> triples) were permanently retired in v3.1.0-alpha.5 (Chore #3).
> The release matrix lists only 64-bit hosts, and the Rust workspace
> carries two independent `compile_error!` tripwires against
> `target_pointer_width != 64`. Shekyl's post-quantum primitives (ML-KEM-768 via `fips203`,
> ML-DSA-65 via `fips204`) state their constant-time guarantees
> against native 64-bit arithmetic; on 32-bit targets the compiler
> emits libgcc helpers (`__muldi3`, `__udivdi3`, `__ashldi3`) with no
> CT guarantee, plus variable-latency `u64` multiply on common
> 32-bit ARM cores — the exact threat model exploited by KyberSlash
> (Bernstein et al., 2024). See `docs/CHANGELOG.md` entry "Retired
> 32-bit build targets" and the audit-trail closure for the full
> argument. If your hardware cannot run 64-bit, Shekyl is not
> appropriate for your machine.

---

## 7) Shekyl binary names and locations

`cargo xtask build` produces:

- daemon: `shekyld`
- CLI wallet: `shekyl-cli`
- wallet RPC: `shekyl-wallet-rpc`
- RPC tunnel: `shekyl-rpc-tunnel`

They come from one `cargo` invocation over the Rust workspace, and
`rust/xtask/matrix.toml` names each host's set.

Every host's set is the same four, Windows included: the Windows archive
and installer carry `shekyl-cli.exe` and `shekyl-wallet-rpc.exe` beside the
daemon and the tunnel. On Windows the wallet reaches its RPC over a named
pipe only its own account can open (`docs/design/WINDOWS_WALLET_SUPPORT.md`).

The binaries are staged in `build/bin/`, or the directory `--out` names.

---

## 8) First-run verification

From your build output directory:

```bash
./shekyld --version
./shekyld --help
./shekyl-cli --help
./shekyl-wallet-rpc --help
```

Start daemon in foreground:

```bash
./shekyld
```

The daemon runs in one of two ways: as you, in the foreground as above,
until you log out; or as a service under an account of its own, through
your platform's service manager (systemd on Linux, rc.d on FreeBSD,
launchd on macOS, the service manager on Windows). On Windows the
installer's "Run the node as a service" component installs it, or
`shekyl-cli service daemon install` from an elevated PowerShell
(`docs/USER_GUIDE.md`, "Background operation"). The shipped systemd unit is the template
`contrib/packaging/linux/shekyld@.service`, one instance per network,
with `shekyl.slice` beside it. The `.deb` and the `.rpm` install both,
create the `shekyl` system account the unit runs as and `/etc/shekyl`,
and place each public network's settings file,
`/etc/shekyl/shekyld-<network>.toml`, when none is there: every option in
it is commented out, so the daemon runs on its defaults. They refuse to install where
an account named `shekyl` is already someone's login, because the daemon
would run with that login's rights, and say how to rename it. They do not
start the daemon. Set what you need in the network's file, then enable
and start that network's instance; before every start it checks the file
as the daemon's account:

```bash
sudo systemctl enable --now shekyld@testnet
```

A package enrolls no one, because it has no installing user to take a
key from. It prints the command that does. A wallet's key belongs to one
network and one account, so the wallet's account prints its fingerprint
with `shekyl-cli --network testnet rpc key show`. An account with no key
yet makes one with `shekyl-cli --network testnet rpc key create`, which
prints the fingerprint; a wallet also makes it the first time it opens its
channel. Once the node runs, an administrator enrolls it:

```bash
sudo shekyl-cli --network testnet rpc client add <fingerprint> wallet
```

Without a package, apply the same two declarations first, because
systemd refuses to start a unit whose account does not exist. They also
declare the RPC tunnel's account `shekyl-tunnel` and its configuration
directory `/etc/shekyl-tunnel`. Check first that no login is named `shekyl`
or `shekyl-tunnel` (`getent passwd shekyl shekyl-tunnel`): the declaration
keeps an account that already exists, and the service would run as it. Then install
both units and enable the daemon; the unit runs `/usr/local/bin/shekyld`:

```bash
sudo cp contrib/packaging/linux/shekyl.sysusers /usr/lib/sysusers.d/shekyl.conf
sudo cp contrib/packaging/linux/shekyl.tmpfiles /usr/lib/tmpfiles.d/shekyl.conf
sudo systemd-sysusers shekyl.conf
sudo systemd-tmpfiles --create shekyl.conf
sudo cp contrib/packaging/linux/shekyld@.service \
  contrib/packaging/linux/shekyl.slice /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now shekyld@testnet
```

The slice is the daemon's own
top-level control group, weighed 4:1 against `user.slice` under
contention, so a daemon that is syncing or verifying keeps about 80 % of
the CPU while a wallet in a user session serves archival shards beside
it (the wallet itself is never a system service). A daemon started by
hand runs in your session and has no slice, and it stops when your
session ends; the shipped unit passes `--service`, which marks the
machine's service instance.

The unit restarts the daemon 30 seconds after a failed exit or a refused
check. It allows three starts in the 600 seconds that begin at the first
of them. The next start in that window is refused, and the instance shows
as failed (`systemctl status shekyld@testnet`, with the daemon's refusal
in `journalctl -u shekyld@testnet`). The count does not clear because a
run was long. It clears once those 600 seconds have passed, or when you
reset it after fixing the cause:

```bash
sudo systemctl reset-failed shekyld@testnet
sudo systemctl start shekyld@testnet
```

A start you run by hand counts too, so another start inside the same 600
seconds is refused the same way. A refused check is not fixed by trying
again. The RPC tunnel's unit has the same limit.

On FreeBSD the release archive carries the daemon binary and an rc.d
script, `rc.d/shekyld` (in the tree at
`contrib/packaging/freebsd/shekyld`). It carries no Tor: the node runs the
tor that FreeBSD's packages install, at `/usr/local/bin/tor`, and manages
it as it manages the bundled Tor on other systems. Install it first. The
script runs `/usr/local/bin/shekyld`, so install that binary from the
archive, then the script:

```bash
pkg install tor
install -m 0555 shekyld /usr/local/bin/shekyld
pw useradd shekyl -d /nonexistent -s /usr/sbin/nologin -c "Shekyl daemon"
install -m 0555 rc.d/shekyld /usr/local/etc/rc.d/shekyld
sysrc shekyld_enable=YES
service shekyld start
```

`sysrc shekyld_args="--network testnet"` selects another network. Once
the node runs, enroll a wallet's fingerprint (the wallet's account prints
it with `shekyl-cli [--network <network>] rpc key show`, as above) as root with
`shekyl-cli [--network <network>] rpc client add <fingerprint> wallet`.
The script runs the daemon as `shekyl` with `--service`, creates
`/var/run/shekyl`, `/var/db/shekyl` and `/var/log/shekyl` before each
start, and restarts it 30 seconds after a failed exit. A clean stop
stays stopped. A refused start is a failed exit, so it is retried, and
the refusal is in syslog. The retries go on for as long as the daemon
fails: rc.d has no limit, so the service never shows a failed state. A
failing service shows in syslog instead, as the daemon's refusal followed
by a `shekyld-supervise` line naming the exit code, every 30 seconds.

Before every start of its Tor the node checks the packaged tor: it and every
directory above it are owned by root, writable by no one else and carry no
access-list entry beyond their mode, it is release 0.4.9.2 or later, and it was built with onion proof of work. A tor
that fails is not run; the node starts without it, and its log says why and
names `pkg install tor` or `pkg upgrade tor`. `pkg upgrade` keeps tor current;
the node starts the new tor at its next Tor start. Do not enable the package's
own `tor` service for Shekyl: the node starts its own tor, with its own
settings.

On macOS the release archive carries the daemon binary, its Tor bundle
(`tor/`) and, in `launchd/`, an installer, the supervisor and the
LaunchDaemon template (in the tree at `contrib/packaging/macos/`). From the
unpacked archive, install and start one network's instance:

```bash
sudo ./launchd/shekyld-install testnet
```

With `--rpc-client-fingerprint <fingerprint>` after the network, the
installer also enrolls that fingerprint as a wallet once the service
answers. The wallet's account prints its fingerprint with
`shekyl-cli [--network <network>] rpc key show`, as above.
A fingerprint the node already holds keeps the ceiling it has. If the
enrollment fails, the service keeps running, the installer exits
with status 3, and it prints the command that enrolls the fingerprint.
Without the option, it enrolls no one and prints that command.

The installer creates `shekyl`, a hidden system account with no login, no
home and no administrator rights. It refuses to continue if an account or
group of that name already exists and could give the daemon more than its
own files: a login, an administrator, a member of `wheel`, a sudo rule, a
uid or gid outside the system range or shared with another account, or a
group with other members. It checks again once the account exists. If
the run stops at any point before the account is accepted, it removes the
account and group it created. It creates
`/var/db/shekyl` (the data home, 0700),
`/Library/Application Support/Shekyl` (where a wallet on this computer
finds the service), `/var/log/shekyl/<network>` and `/etc/shekyl`, and
clears any access control list on each of them, so only their modes
decide who can reach them.
Only one run of the installer at a time is allowed, for any network. A
second run stops with a message while the first is still going.

Each network gets its own copy of `shekyld`, its Tor bundle and the
supervisor, in `/usr/local/libexec/shekyl/<network>`. Every file in the
copy belongs to root, carries no access control list, and every account
can read it. Every directory on
that path must belong to root, and no other account may be able to write
to it, either through its mode or through an access control list.
Otherwise another account could replace the program launchd runs, so the
installer names the directory and installs nothing. The installer puts
the new copy beside the installed one and checks the configuration with
it, as `shekyl`, while the service keeps running. If the daemon refuses the
configuration, the installer removes the new copy and changes nothing. If
it accepts, the installer stops the service, puts the new copy in place,
writes `/Library/LaunchDaemons/org.shekyl.shekyld.<network>.plist` and
starts it. If anything fails after the stop, the installer puts back the
copy and the plist it found, starts the service again if it was
running, and leaves a service you disabled disabled. launchd starts it
again at every boot. The settings file is
`/etc/shekyl/shekyld-<network>.toml` when you make one (root:shekyl 0640).
Running the installer again, from this archive or a newer one, reinstalls
that network's copy and restarts its service; another network on the same
computer keeps running on its own copy, so two networks can run different
releases.

The daemon runs as `shekyl` with `--service`. Before every start the
supervisor checks the configuration with the same arguments, and starts
the daemon only if the check passes; it restarts the daemon 30 seconds
after a failed exit or a refused check. A clean stop stays
stopped. If the supervisor itself is killed, launchd starts it again. A
refused start is in `/var/log/shekyl/<network>/launchd.log`. The retries
go on for as long as the daemon fails: launchd has no limit, so the
service never shows a failed state. A failing service shows in
`launchd.log` instead, as the daemon's refusal followed by a
`shekyld-supervise` line naming the step and its exit code, every 30
seconds.
`sudo launchctl bootout system/org.shekyl.shekyld.testnet` stops the
service until the next boot; remove its plist from `/Library/LaunchDaemons`
to keep it stopped.

The archive also carries the RPC tunnel's service,
`sudo ./launchd/shekyl-rpc-tunnel-install <network>`, which lets this
computer's programs use a node on another. It runs as its own hidden
account, `_shekyl-tunnel`, which cannot read a node's files. On Windows
`shekyl-cli service tunnel install` does the same. Both are in
`docs/USER_GUIDE.md`, "RPC Tunnel". The tunnel's macOS installer and the
node's share one lock, so one of them runs at a time.

A staking wallet keeps its stake running only while it is open: its scan,
serving, bond post and claims stop when it closes. On Linux the packages
install a per-user unit, `shekyl-wallet-rpc@.service` in
`/usr/lib/systemd/user`, that opens one wallet whenever its account's
services start, after a reboot or a crash too. It is never a system
service, and the package enables nothing: the wallet runs as the account
that owns it. As that account, name the wallet and a file holding its
password in `~/.shekyl/shekyl-wallet-rpc-testnet.toml`:

```toml
wallet-file = "/home/alice/.shekyl/wallets/testnet/staking.wallet"
wallet-password-file = "/home/alice/.shekyl/staking.password"
```

The configuration file must exist, or the start is refused rather than
run with no wallet, and only its account may write it (`chmod 600`). The
password file must be owned by that account and readable by it alone
(`chmod 600`), never by the daemon's `shekyl` account. Anyone who can read it can open the wallet, so keep only the
stake's bond and fees in a wallet opened this way. An administrator lets
the account's services run while nobody is logged in, once; then the
account enables the unit:

```bash
sudo loginctl enable-linger alice
systemctl --user enable --now shekyl-wallet-rpc@testnet
```

Before every start the unit checks the configuration with the same
arguments. A wallet that cannot be opened ends the server with status 4,
apart from a configuration refusal's 2: the password file missing or
readable by another account, the wallet's files missing or of another
network, a wrong password, or the wallet held open by another program.
The check finds the file faults before the start; a wrong password shows
at the start. The reason is in
`journalctl --user -u shekyl-wallet-rpc@testnet`. The wallet opens while
the node is still down, so a reboot does not use up the restarts. The unit restarts a
failed exit 30 seconds later, with the daemon unit's limit of three
starts in 600 seconds, then shows as failed. Fix the cause, then clear it:

```bash
systemctl --user reset-failed shekyl-wallet-rpc@testnet
systemctl --user start shekyl-wallet-rpc@testnet
```

The server listens only on a socket only its account can reach,
`$XDG_RUNTIME_DIR/shekyl-wallet-rpc-testnet/rpc.sock`, never on a TCP
port: the wallet behind it is open, and a loopback port lets any account
on the computer spend from it. Do not set `rpc-listen` in the file (beside
the socket the start is refused). As the account:

```bash
curl --unix-socket "$XDG_RUNTIME_DIR/shekyl-wallet-rpc-testnet/rpc.sock" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":0,"method":"get_version"}' http://localhost/json_rpc
```

The wallet reaches this computer's node like any wallet does, so enroll
its fingerprint as above. macOS and Windows have no such service yet.

`--detach`, `--pidfile`, and the Windows `--*-service` flags were
removed in V3.1; the daemon now only runs in the foreground and is
supervised externally. The GUI wallet embeds `shekyld` as a Tauri
sidecar and does not require a separate service unit.

RPC is operator-to-operator. Restricted RPC is a view-only listener for
your own wallet, not a public remote node.

---

## 9) Building for older systems

A binary links the libc of the machine it was built on, so one built on a
current distribution may not run on an older one. Use a release archive,
which is built on Ubuntu 22.04, or build on the oldest system you need to
support. `README.md`, "Cross Compiling", covers `cargo xtask dist --host
<host>`, which builds a release host from the `depends` system.

---

## 10) Runtime safety notes

- RPC is operator-to-operator (a daemon you control). Restricted RPC is a
  view-only listener for *your* wallet, not a public remote node.
- The wallet RPC, the daemon's view listener and the RPC tunnel's loopback
  port answer only `application/json` requests addressed to an IP address
  or `localhost`, so a web page in your browser cannot drive them or read
  their answers.
- Run the RPC tunnel as its service, not under the same account as a node:
  there it could read that account's files, the node's console key among
  them. Its loopback port is open to every program on the computer, every
  user's included, so enroll it for the fewest grants its programs need
  (`docs/USER_GUIDE.md`, "RPC Tunnel").
- On macOS, if you encounter refresh/runtime instability, try `--max-concurrency 1`.
- Keep daemon and wallet versions from the same build.
- A service keeps its chain at the platform's data home: `/var/lib/shekyl/<network>` on
  Linux, `/var/db/shekyl/<network>` on FreeBSD and macOS. It refuses `--data-dir`; to
  keep the chain on another disk, mount that disk at the data home.

---

## 11) Troubleshooting

### The build fails on a missing submodule

Fix:

```bash
git submodule update --init --force
```

Then rerun `cargo xtask build`.

### `cargo xtask` refuses the build

It refuses a `rustc` other than the channel `rust/rust-toolchain.toml` pins,
and settings on the build machine that would change the binaries, such as
`RUSTFLAGS`, `CARGO_PROFILE_*` or `CARGO_BUILD_TARGET`. Install the pinned
channel, or unset the variable its message names.

### `cargo` is not found

Install Rust with rustup (section 3), then rebuild.

### Missing dependencies

Install packages for your distro from the dependency section in `README.md`, then rebuild.

### Built binaries do not run on an older Linux distribution

See section 9.

---

## 12) Related docs

- `README.md` (full dependency matrix and platform specifics)
- `rust/xtask/matrix.toml` (each host's binaries and everything cargo is given)
- `shekyl-dev/docs/SEEDS_SETUP.md` (seed bootstrap model and runtime seed/peer controls)
- `shekyl-dev/docs/SEED_NODE_DEPLOYMENT.md` (step-by-step seed node and shekyl.org caching deployment)
- `docs/POST_QUANTUM_CRYPTOGRAPHY.md` (canonical PQC spec and reboot-only transaction format)
- `docs/FCMP_PLUS_PLUS.md` (FCMP++ design document)
