# Shekyl CLI User Guide

This guide covers the command-line tools shipped with shekyl-core. If you
prefer a graphical interface, see the
[Shekyl GUI Wallet User Guide](https://github.com/Shekyl-Foundation/shekyl-gui-wallet/blob/main/docs/USER_GUIDE.md)
instead -- both guides share the same section structure so you can
cross-reference equivalent features.

Links to other documents point into the repository's `docs/` folder. If
you are reading this inside a release archive, find them at
<https://github.com/Shekyl-Foundation/shekyl-core/tree/main/docs>.

---

## Table of Contents

1. [Introduction and Prerequisites](#introduction-and-prerequisites)
2. [Running a Node (shekyld)](#running-a-node-shekyld)
3. [Wallet Basics (shekyl-cli)](#wallet-basics-shekyl-cli)
4. [Sending and Receiving](#sending-and-receiving)
5. [Staking](#staking)
6. [Mining](#mining)
7. [PQC Multisig](#pqc-multisig)
8. [Anonymity Networks (Tor)](#anonymity-networks-tor)
9. [Network Selection](#network-selection)
10. [Post-Quantum Security](#post-quantum-security)
11. [Wallet RPC Server](#wallet-rpc-server-shekyl-wallet-rpc)
12. [RPC Tunnel](#rpc-tunnel-shekyl-rpc-tunnel)
13. [Security and Backup](#security-and-backup)
14. [Troubleshooting](#troubleshooting)
15. [Logging](#logging)
16. [Glossary](#glossary)
17. [Getting Help](#getting-help)

---

## Introduction and Prerequisites

### What are the CLI tools?

Shekyl ships a set of command-line programs for running a node, managing
wallets, and working with blockchain data. They are the same programs that
the GUI wallet uses behind the scenes, and they give you full control over
every feature.

Use the CLI tools when you want to:

- Run a dedicated node on a server (headless, no desktop environment)
- Script wallet operations or build integrations
- Access advanced features not yet exposed in the GUI
- Operate over SSH or inside containers

### System requirements

- **OS / architecture:** Linux (**x86_64, ARM64 only**), macOS (Intel,
  Apple Silicon), Windows (**64-bit only**, via MSYS2). **32-bit
  targets are not supported and must not be used:** Shekyl's
  post-quantum primitives (ML-KEM-768, ML-DSA-65) require 64-bit
  arithmetic for their constant-time security property, and running a
  32-bit Shekyl wallet exposes the wallet private key to a published
  timing-side-channel attack class (see `docs/STRUCTURAL_TODO.md`
  §"32-bit targets cannot safely run Shekyl" for the technical
  analysis). If your hardware is 32-bit-only — older Raspberry Pi Zero
  / Pi 1, pre-2005 x86 desktops, some embedded boards — Shekyl is not
  appropriate for it.
- **Disk:** ~50 GB for a full node (every node prunes the same way under
  archival pruning once it lands; there is no pruning flag — see
  `docs/design/ARCHIVAL_PRUNED_DAEMON_MODE.md`)
- **RAM:** 4 GB minimum, 8 GB recommended during initial sync. A wallet
  also keeps about 4.5 KB in memory for each output it holds (the membership
  path data it reads on every spend; a wallet with 10,000 outputs keeps about
  45 MB)
- **Network:** Reliable broadband; the initial sync downloads the full chain

### Shipped executables

| Binary | Purpose |
|--------|---------|
| `shekyld` | Full node daemon -- connects to the network, syncs the chain, relays transactions |
| `shekyl-cli` | Interactive command-line wallet |
| `shekyl-wallet-rpc` | Wallet RPC server for programmatic access |

### Getting the binaries

Download pre-built releases from the
[GitHub releases page](https://github.com/Shekyl-Foundation/shekyl-core/releases),
or build from source following the
[Installation Guide](INSTALLATION_GUIDE.md).

---

## Running a Node (`shekyld`)

The daemon is the engine of the Shekyl network. It downloads and verifies
every block, maintains the UTXO set, and relays transactions. Your wallet
talks to the daemon -- it cannot function without one.

### First launch

```bash
./shekyld
```

On first run, `shekyld` creates a data directory and begins downloading the
blockchain from peers. The data directory is the network's name under the
daemon's root, for every network: `mainnet`, `testnet`, `stagenet` or
`regtest`. The log file, `shekyld-<network>.log`, is inside it. The roots
are:

- **Linux:** `~/.shekyl/` (so mainnet's data is in `~/.shekyl/mainnet/`)
- **macOS:** `~/.shekyl/`
- **Windows:** `$env:LOCALAPPDATA\Shekyl\` (the per-account root; a service install uses `$env:ProgramData\shekyl\`). Windows paths and commands in this guide are written for PowerShell (Windows PowerShell 5.1 or PowerShell 7), the shell every line Shekyl prints on Windows is for; `cmd` is not supported.

**The owner's socket (Linux and macOS).** A daemon you start yourself
serves your own account on a private socket in your session directory:
`/run/user/<uid>` on Linux, the per-user temporary directory on macOS. The
start line names the network, the instance and the socket's path. The
daemon's life is the socket's: when your session ends and the directory
goes, the daemon stops cleanly, so a daemon left running in `tmux` or
`screen` stops at logout. To keep one running past logout, run it as a
service (`--service`, which the shipped unit passes), or, on a Linux
host that runs systemd-logind, keep your session with
`loginctl enable-linger`. Where there is no session directory at all (a
CI runner, a container, `sudo -u`, cron, and always on FreeBSD) the
daemon refuses to start and says so; pass `--service`, or name a
directory you own with mode 0700 in `--rpc-socket-dir`.

A second daemon of the same network, started by the same account, is
refused while the first is running. A deliberate second node on one
machine is a named instance with its own data:
`--instance bench --data-dir <its own directory>`.

To check a configuration without starting, add `--config-verify` to the
command you would start with, run as the account that will run the daemon:

```bash
./shekyld --network testnet --config-verify
```

It reads the configuration file and every flag exactly as a start would,
checks that the account could create the data directory and the log file,
reads the network marker, judges the development levers and the managed
Tor's pin, and exits: 0 when a start would accept, with the account
checked and the effective configuration on standard output; 2 when a
start would refuse, with the same typed refusals on standard error. It
creates nothing, takes no lock and joins no network, so it can run while
the daemon is up. A port already in use and Tor's bootstrap are outside
its verdict.

Initial sync takes several hours depending on your hardware and network.
To see where it is, run `chain` in `shekyl-cli` (no wallet needed): while
the daemon is still catching up, a `Target: … (syncing)` line sits under
its height, and the line is gone once the daemon reports itself
synchronised.

### Configuration file

Instead of passing options on the command line, you can write them in a
configuration file. The file is TOML; each key is an option's name, spelled
as on the command line without the leading dashes, and a switch is `true`
or `false`. The daemon reads `/etc/shekyl/shekyld-<network>.toml` by
default (`shekyld-mainnet.toml` on mainnet; on Windows the file sits in the
daemon's root), and `--config-file /path/to/file.toml` names another. The
network itself is always given on the command line, because it chooses the
file. A file that anyone but root and the daemon's account can write is
refused.

A file that holds a SOCKS username or password is read only by root, by
the daemon's account, and by the daemon's group while that account is the
group's only member (a service install keeps the file `root:shekyl`
`0640`). The check reads the accounts the system enumerates. A directory
service that is stopped, or that does not list its accounts, is treated as
listing none of them, so its accounts are not seen: keep the daemon's group
a local group.

<!-- shekyld-example: begin -->
```toml
# shekyld configuration file. Every key is an option's name, spelled
# as on the command line without the leading dashes. The network is
# always given on the command line, because it chooses the file.
# Every line below is commented out: uncomment one to set it.

# This node's name, for a second node of the same network on this machine:
# 1 to 16 lower-case letters, digits or hyphens. Unset is the default
# instance. A named instance needs its own data-dir. Not with service: a
# service is the machine's one node of its network.
# instance = "<name>"

# The data directory. An explicit path is used as given. Not with service:
# a service's data directory is always its root's <network>.
# Default: the daemon's root, <network>.
# data-dir = "/path"

# The log file.
# Default: the daemon's root, <network>/shekyld-<network>.log.
# log-file = "/path"

# The log level: error, warn, info, debug or trace.
# log-level = "warn"

# A log level for one subsystem, as subsystem=level; `none` is no
# overrides.
# log-category = "none"

# The disk the log may use, live file and archives together.
# log-size-max = "1GiB"

# The clearnet connector.
# clearnet = "on"

# The Tor connector: a managed Tor, the operator's own Tor, or off.
# tor = "managed"

# The operator's Tor SOCKS endpoint; required with tor = operator.
# tor-socks = "<address>:<port>"

# The SOCKS username for tor-socks.
# tor-socks-username = "<secret>"

# The SOCKS password for tor-socks.
# tor-socks-password = "<secret>"

# This node's onion service and virtual port, on the operator's Tor.
# tor-onion = "<56 characters>.onion:11021"

# The local endpoint the operator's Tor forwards tor-onion to; required
# with it.
# tor-onion-listen = "<address>:<port>"

# This node's persistent onion: Tor's own hs_ed25519_secret_key; tor =
# managed only. Unset, the managed Tor's onion is new at every boot.
# tor-onion-key-file = "/path"

# The managed Tor binary; tor = managed only. It is verified against the
# pin wherever it is; on FreeBSD, which runs the system's tor, it is held
# to the system tor's check instead.
# Default: tor/tor beside the executable, else the version-exact bundle
# directory under /opt/shekyl/ on Unix; on FreeBSD the system's
# /usr/local/bin/tor.
# tor-file = "/path"

# A SOCKS proxy for clearnet dials.
# clearnet-socks = "<address>:<port>"

# The SOCKS username for clearnet-socks.
# clearnet-socks-username = "<secret>"

# The SOCKS password for clearnet-socks.
# clearnet-socks-password = "<secret>"

# The clearnet listen endpoints; `none` is dial-only on clearnet. Beside
# `clearnet off`, `none` confirms it.
# Default: 0.0.0.0 and the network's p2p port.
# clearnet-listen = ["0.0.0.0:11021"]

# The clearnet endpoints peers can reach this node at; at most one per
# address family. Beside `clearnet off`, `none` confirms it.
# clearnet-advertise = ["<public-address>:11021"]

# Accept peers at private addresses, for a private test network.
# p2p-local = true

# Peers to connect to, by IP or onion.
# p2p-peer = "none"

# The only peers to connect to; non-empty declares a closed network.
# p2p-closed-peer = "none"

# Disclose known peers and this node's address below the white-diversity
# floor, for bootstrapping a small network.
# p2p-disclose-early = true

# A file of addresses to refuse, one per line.
# p2p-ban-file = "/path"

# The upload rate limit, or `unlimited`.
# p2p-upload-max = "unlimited"

# The download rate limit, or `unlimited`.
# p2p-download-max = "unlimited"

# A command to run on a new block, with {height} and {hash}.
# notify-block = ["/path/to/command", "{height}"]

# A command to run on a reorganization, with {split-height}, {height},
# {added} and {removed}.
# notify-reorg = ["/path/to/command", "{split-height}"]

# A command to run on a block-rate warning, with {window}, {observed} and
# {expected}.
# notify-block-rate = ["/path/to/command", "{window}"]

# Start the miner at start, to mine-address.
# mine = "off"

# The address the miner pays.
# mine-address = "<address>"

# The mining thread count, or `auto`.
# mine-threads = "auto"

# The authenticated channel's listeners: enrolled clients reach the node
# here over the Noise channel, from this host or another. Any address, a
# wildcard included; `none` is no channel listener.
# Default: for a service, 127.0.0.1 and the network's channel port; for a
# node run as its owner, none.
# rpc-listen = ["127.0.0.1:11029"]

# The directory for the owner's socket, where the account has no session
# directory (a test host). It must be local, owned by this account, with
# mode 0700. Unset uses the session directory.
# rpc-socket-dir = "/path"

# The plaintext view listeners, loopback only; an address with no port
# takes the network's view port.
# rpc-view-listen = "none"

# Web origins allowed to call the RPC; `none` denies all. `*` is refused.
# rpc-cors-origin = "none"

# The RPC connection cap.
# rpc-connections-max = 25
```
<!-- shekyld-example: end -->

Every option's name, kind and default is in `shekyld --help`.

### Daemon options

Generated from the daemon's table (`INPUT_GRAMMAR.md` IG-9); `shekyld
--help` prints the same rows. "Where" says whether an option is given on
the command line, in the configuration file, or either; "Runtime" says
whether `option_set` changes it while the daemon runs.

<!-- shekyld-options: begin -->
| Option | Kind | Default | Where | Runtime | Description |
|--------|------|---------|-------|---------|-------------|
| `help` | switch | — | command line | no | Print the options and exit. |
| `version` | switch | — | command line | no | Print the version and the operating system, and exit. |
| `rpc-console-key-reset` | switch | — | command line | no | Replace a service's console key and exit without starting: takes the data directory's lock, writes the new key's private half, and touches no other enrollment. Service mode only, with the service stopped, as the data directory's owner (elevated, on Windows); refused while the daemon runs. |
| `config-verify` | switch | — | command line | no | Check the configuration as a start would and exit without starting: nothing is created, no lock is taken and no network is joined. Prints the account checked and the effective configuration; a refusal is start's own. |
| `network` | `mainnet` / `testnet` / `stagenet` / `regtest` | `mainnet` | command line | no | The network to run: mainnet, testnet, stagenet or regtest. Chooses the configuration file. |
| `service` | switch | — | command line | no | Run as this machine's service instance, started by the service manager under the daemon's own account. Serves no owner socket. On Windows only the service manager starts it: the installed service's command line carries it. |
| `owning-connection` | integer ≥ 3 | — | command line | no | The descriptor (a socket handle on Windows) of one end of a connected stream socket pair the starting process created for this daemon. The daemon writes a ready line on it once its owner's socket is served, and stops when the other end closes. For a wallet that starts its own daemon; not with service. |
| `instance` | name (an instance name) | — | both | no | This node's name, for a second node of the same network on this machine: 1 to 16 lower-case letters, digits or hyphens. Unset is the default instance. A named instance needs its own data-dir. Not with service: a service is the machine's one node of its network. |
| `config-file` | absolute path, or `none` | /etc/shekyl/shekyld-\<network>.toml on Linux, FreeBSD and macOS; on Windows shekyld-\<network>.toml in the daemon's root, and for a service in its network's data directory | command line | no | The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused; `none` reads no file, for a program that starts its own daemon on the command line alone. |
| `data-dir` | absolute path | the daemon's root, \<network> | both | no | The data directory. An explicit path is used as given. Not with service: a service's data directory is always its root's \<network>. |
| `log-file` | absolute path | the daemon's root, \<network>/shekyld-\<network>.log | both | no | The log file. |
| `log-level` | `error` / `warn` / `info` / `debug` / `trace` | `warn` | both | yes | The log level: error, warn, info, debug or trace. |
| `log-category` | map to `error` / `warn` / `info` / `debug` / `trace` | `none` | both | yes | A log level for one subsystem, as subsystem=level; `none` is no overrides. |
| `log-size-max` | bytes, such as `512MiB` (at least 1) | `1GiB` | both | no | The disk the log may use, live file and archives together. |
| `clearnet` | `on` / `off` | `on` | both | no | The clearnet connector. |
| `tor` | `managed` / `operator` / `off` | `managed` | both | no | The Tor connector: a managed Tor, the operator's own Tor, or off. |
| `tor-socks` | IP endpoint (`address:port`) | — | both | no | The operator's Tor SOCKS endpoint; required with tor = operator. |
| `tor-socks-username` | secret (file only, never shown) | — | file | no | The SOCKS username for tor-socks. |
| `tor-socks-password` | secret (file only, never shown) | — | file | no | The SOCKS password for tor-socks. |
| `tor-onion` | v3 onion with a port | — | both | no | This node's onion service and virtual port, on the operator's Tor. |
| `tor-onion-listen` | IP endpoint (`address:port`) | — | both | no | The local endpoint the operator's Tor forwards tor-onion to; required with it. |
| `tor-onion-key-file` | absolute path | — | both | no | This node's persistent onion: Tor's own hs_ed25519_secret_key; tor = managed only. Unset, the managed Tor's onion is new at every boot. |
| `tor-file` | absolute path | tor/tor beside the executable, else the version-exact bundle directory under /opt/shekyl/ on Unix; on FreeBSD the system's /usr/local/bin/tor | both | no | The managed Tor binary; tor = managed only. It is verified against the pin wherever it is; on FreeBSD, which runs the system's tor, it is held to the system tor's check instead. |
| `clearnet-socks` | IP endpoint (`address:port`) | — | both | no | A SOCKS proxy for clearnet dials. |
| `clearnet-socks-username` | secret (file only, never shown) | — | file | no | The SOCKS username for clearnet-socks. |
| `clearnet-socks-password` | secret (file only, never shown) | — | file | no | The SOCKS password for clearnet-socks. |
| `clearnet-listen` | list of IP endpoint (`address:port`) (`none` for empty) | 0.0.0.0 and the network's p2p port | both | no | The clearnet listen endpoints; `none` is dial-only on clearnet. Beside `clearnet off`, `none` confirms it. |
| `clearnet-advertise` | list of IP endpoint (`address:port`) (`none` for empty) | — | both | no | The clearnet endpoints peers can reach this node at; at most one per address family. Beside `clearnet off`, `none` confirms it. |
| `p2p-local` | switch | — | both | no | Accept peers at private addresses, for a private test network. |
| `p2p-peer` | list of IP endpoint or v3 onion with a port (`none` for empty) | `none` | both | no | Peers to connect to, by IP or onion. |
| `p2p-closed-peer` | list of IP endpoint or v3 onion with a port (`none` for empty) | `none` | both | no | The only peers to connect to; non-empty declares a closed network. |
| `p2p-disclose-early` | switch | — | both | no | Disclose known peers and this node's address below the white-diversity floor, for bootstrapping a small network. |
| `p2p-ban-file` | absolute path | — | both | no | A file of addresses to refuse, one per line. |
| `p2p-upload-max` | rate, such as `1MiB/s` (at least 1), or `unlimited` | `unlimited` | both | yes | The upload rate limit, or `unlimited`. |
| `p2p-download-max` | rate, such as `1MiB/s` (at least 1), or `unlimited` | `unlimited` | both | yes | The download rate limit, or `unlimited`. |
| `notify-block` | command (an array of words; placeholders `{height}`, `{hash}`) | — | file | no | A command to run on a new block, with {height} and {hash}. |
| `notify-reorg` | command (an array of words; placeholders `{split-height}`, `{height}`, `{added}`, `{removed}`) | — | file | no | A command to run on a reorganization, with {split-height}, {height}, {added} and {removed}. |
| `notify-block-rate` | command (an array of words; placeholders `{window}`, `{observed}`, `{expected}`) | — | file | no | A command to run on a block-rate warning, with {window}, {observed} and {expected}. |
| `mine` | `on` / `off` | `off` | both | no | Start the miner at start, to mine-address. |
| `mine-address` | Shekyl address | — | both | no | The address the miner pays. |
| `mine-threads` | integer ≥ 1, or `auto` | `auto` | both | no | The mining thread count, or `auto`. |
| `rpc-listen` | list of IP endpoint (`address:port`) (`none` for empty) | for a service, 127.0.0.1 and the network's channel port; for a node run as its owner, none | both | no | The authenticated channel's listeners: enrolled clients reach the node here over the Noise channel, from this host or another. Any address, a wildcard included; `none` is no channel listener. |
| `rpc-socket-dir` | absolute path | — | both | no | The directory for the owner's socket, where the account has no session directory (a test host). It must be local, owned by this account, with mode 0700. Unset uses the session directory. |
| `rpc-view-listen` | list of IP address, with or without a port (`address[:port]`) (`none` for empty) | `none` | both | no | The plaintext view listeners, loopback only; an address with no port takes the network's view port. |
| `rpc-cors-origin` | list of web origin (`none` for empty) | `none` | both | no | Web origins allowed to call the RPC; `none` denies all. `*` is refused. |
| `rpc-connections-max` | integer ≥ 1 | `25` | both | no | The RPC connection cap. |
<!-- development rows, live on the named networks only and not in --help: dev-sync (regtest); dev-relay-cover (testnet, stagenet, regtest); dev-rpc (regtest); dev-difficulty (regtest); dev-pow-seed-epoch-blocks (regtest); dev-pow-seed-epoch-lag (regtest); dev-settlement-epoch-blocks (regtest); dev-archival-reorg-depth (regtest) -->
<!-- shekyld-options: end -->

Wallets on another machine use the authenticated listener configured with
`rpc-listen`. The owner socket is the default for a wallet running under the
node's account. The plaintext view listener (`rpc-view-listen`) is loopback
only, and it answers only requests whose `Content-Type` is
`application/json` and that are addressed to its IP address or
`localhost`, so a web page in your browser can neither post to it nor
read your node through it. The wallet RPC server also accepts only local
listeners.

**Background operation**

`shekyld` always runs in the foreground. Use your platform's service
manager for background operation (systemd on Linux, launchd on macOS,
the service manager on Windows); the GUI wallet supervises its own bundled
`shekyld` via the Tauri sidecar. An example systemd unit lives at
`contrib/packaging/linux/shekyld@.service`, one instance per network
(`systemctl enable --now shekyld@testnet`); it passes `--service`, so the
daemon runs as the machine's service instance, serves no owner's socket,
and keeps its loopback RPC listeners. On Windows the installer's optional
**Run the node as a service** component installs the service
`shekyld-<network>` for the network you pick, under its own account, and
lets in the wallet key whose fingerprint you give; it fills in your own
key's when the installer runs as you, and the wallet shows it in Settings,
under Daemon Connection. What the install says, whether your key was let
in and the command that lets it in if not, is in the installer's details,
one line each; a box says how it ended. From an elevated PowerShell the same install is
`shekyl-cli service daemon install --rpc-client-fingerprint <fingerprint>`
(add `--network <network>` for any network but mainnet), and
`shekyl-cli service daemon remove` takes it down, keeping its data. An
upgrade stops each installed node service before it replaces a file, and
starts again each one that was running. A folder outside Program Files is
warned of before anything is installed, since other accounts may be able
to replace Shekyl's programs there; `service daemon install` names such a
folder the same way, and both go on; the installer writes the warning
to `setup.log` in the install folder, which a silent install has no
other place for. It refuses to run over a service
another folder's `shekyl-cli` installed, which runs that folder's
`shekyld.exe`; remove it with that `shekyl-cli` first. The uninstaller removes each one,
and asks for each network's data directory under `%ProgramData%\shekyl`
whether to delete it too. It keeps it unless told to, and always on a
silent uninstall. Some of its files only the service's account may open,
and taking ownership of them does not let an administrator delete them. To
delete a kept directory later, install Shekyl and run
`shekyl-cli service daemon remove --data` from an elevated PowerShell (add
`--network <network>` for any network but mainnet); it deletes the
directory whether or not a service is installed. The daemon has no console and
reads nothing from stdin; its commands are `shekyl-cli` words (see
[Commands](#commands)).

**A Windows service that stops at its start**

When the node's Windows service stops at its start, the System log has a
7024 event: "terminated with the following service-specific error:
%%536870914". `sc queryex shekyld-<network>` shows
`SERVICE_EXIT_CODE 536870914 (0x20000002)`. That number is the node's own
code with bit 29 set, marking it as the application's, so Windows shows no
message of its own for it. The node's code is the number less 536870912
(`0x20000000`), the low digits of the hex form: 1 is a failure, 2 a
refusal, and 4 a refused wallet. The reason is in the node's log file,
`shekyld-<network>.log` in its network's data directory. The node writes
nothing to the Event Log.

**Crash dumps**

`shekyld` hardens itself before it reads an argument: on every Unix it
writes no core file whatever the system's limit, and on Linux and
FreeBSD a process that is not root cannot attach a debugger to it. A
fault ends it by the signal; a stack overflow prints the runtime's
message and ends it by `SIGABRT` (on FreeBSD by `SIGSEGV` without the
message). On Windows it raises no fault dialog and ends itself before
Windows Error Reporting is consulted: a fault or a stack overflow exits
with the exception's code (`0xC0000005`, `0xC00000FD`), a panic with
`0xC0000409`, and none of them writes a dump or a report, whatever the
machine's policy (shown on a machine with a `LocalDumps` policy in
force, 2026-11-02). The installer also excludes `shekyld.exe` from
Windows Error Reporting's reporting, as a backstop for the failures the
process cannot route itself — an allocation failure, heap corruption the
system detects, a C++ stack check. In the same run those fail-fast exits
wrote no dump either while the daemon's own error mode stood; the
backstop is for the case it does not. A test program hardened as the
daemon is, under a full-dump policy, wrote no dump for an `abort` or a
failed allocation either (2026-12-29). Heap corruption the system detects
wrote no dump on the test machine even without hardening, so that case is
not shown. The backstop
does not reach a **LocalDumps** policy: on a machine where
`HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps`
exists (by Group Policy or by hand), Windows can still write a dump of a
failure the process cannot route itself to that policy's folder (by
default `$env:LOCALAPPDATA\CrashDumps`). At `DumpType` 2 (a full dump) or
0 (a custom dump) it holds the process's whole memory. At 1, or with no
`DumpType`, it is a minidump, which still holds some memory near the
crash. On such a machine, set `DumpType` to 1 in the program's own
subkey, `LocalDumps\shekyld.exe`. Do not create `LocalDumps` where it
does not exist: the key alone turns local dumps on for every program.
Treat the dump folder as you treat the data directory: while the daemon
holds no wallet keys, it does hold its onion service's secret key, its
peer list and its mining address.

### Commands

`shekyld` takes options. A bare word is refused. Daemon commands — chain
height, a transaction, mining, stopping the daemon — are `shekyl-cli`
words, against the daemon this wallet is using.

---

## Wallet Basics (`shekyl-cli`)

`shekyl-cli` is an interactive shell: start it, then type commands at the
prompt. The prompt always names the network — and the open wallet, when
there is one:

```
mainnet>
testnet:miner>
```

Type `help` for the command list grouped by subject, and `help <command>`
for that command's arguments. Tab completes a subject, then its verbs,
then its flags. Up-arrow recalls earlier commands. A line above the prompt
shows the CLI version, the local time, and wallet sync: synced, a block
count behind, no wallet, daemon unreachable, or wallet RPC unreachable.
A failed wallet-RPC read is not reported as a dead daemon.
A pipe runs the same commands and stops at the first failure; pass
`--wallet-password-file` with `--wallet-file`. Options come before the
command: `shekyl-cli --network testnet balance`, not the other way round.

`shekyl-cli` runs on mainnet unless `--network` names testnet, stagenet or
regtest. On mainnet, leave `--network` out; on any other network, give it.
`shekyl-cli --help` says so first, and `help` opens with the run's network.
A command a Shekyl program prints for you to type follows the same rule:
it leaves `--network` out on mainnet and names any other network. This
guide writes such a command `shekyl-cli [--network <network>] ...`: drop
the brackets' part on mainnet, and put the network's name in it otherwise.

Wallet files live under `~/.shekyl/wallets/<network>/` by default
(`$env:LOCALAPPDATA\Shekyl\wallets\<network>\` on Windows), one directory
per network, so a testnet wallet can never shadow a mainnet one.
`--wallet-dir <path>` overrides the directory. The shell keeps its command
history beside them, in `~/.shekyl/shekyl-cli-history.txt`.

**Crash dumps.** `shekyl-cli` and `shekyl-wallet-rpc` harden themselves as
`shekyld` does, before they read an argument: on every Unix they write no
core file whatever the system's limit, and on Linux and FreeBSD a process
that is not root cannot attach a debugger to them. An open wallet holds
its keys in memory; a crash does not copy them to disk. On Windows a
fault, a stack overflow or a panic ends the process with its code before
Windows Error Reporting is consulted, as the daemon's does, and the
installer excludes `shekyl-cli.exe` and `shekyl-wallet-rpc.exe` from
Windows Error Reporting's reporting beside `shekyld.exe`. Neither reaches
a **LocalDumps** policy: on a machine with one, set `DumpType` to 1 in
each program's own subkey (`LocalDumps\shekyl-cli.exe`,
`LocalDumps\shekyl-wallet-rpc.exe`), as for the daemon, and treat the
dump folder as holding wallet secrets.

### Creating a new wallet

At the prompt:

```
mainnet> wallet create mywallet
```

You will be prompted for a password, and the wallet's 24-word BIP-39 seed
phrase (English wordlist) is shown **once** — **write it down on paper
immediately**. This seed is the only way to recover your funds if your
wallet file is lost. To keep the seed out of logs and scrollback, `wallet create`
refuses to print it when output is piped or redirected. A script uses
`--mnemonic-file` below.

For scripts, `--mnemonic-file` writes the seed to a new file instead of the
terminal (created `0600`, refusing to overwrite). The password comes from
`--wallet-password-file`, a file only your account can read, or `stdin`:

```bash
./shekyl-cli --wallet-password-file /safe/path/password \
    wallet create mywallet --mnemonic-file /safe/path/seed.txt
```

Your wallet is automatically a V3 wallet with full post-quantum key material
(Ed25519 + ML-DSA-65). No extra steps are needed.

### Restoring from a seed phrase

At the prompt:

```
mainnet> wallet restore mywallet
```

The wallet asks for the seed without showing it, so it never reaches a
command line or your shell history. To restore from a file only your account
can read, with an optional block to start scanning from:

```bash
./shekyl-cli --wallet-password-file /safe/path/password \
    wallet restore mywallet --mnemonic-file /safe/path/seed.txt \
    --wallet-restore-height 120000
```

If you opted in to a BIP-39 passphrase at creation, you will need it here
too. After a restore, run `refresh` to scan the chain for your funds.

The seed words are the only restore path: every wallet key (spend, view,
message-signing, ML-KEM) derives from the master seed, so there is no
separate restore-from-keys flow and no view-only wallet variant.

### Opening an existing wallet

At the prompt:

```
mainnet> wallet open mywallet
```

or open at startup:

```bash
./shekyl-cli --wallet-file ~/.shekyl/wallets/mainnet/mywallet.wallet
```

The path is absolute and ends in `<name>.wallet`; its folder is the wallet
directory.

### Connecting to a daemon

Use a daemon you operate. Without `--daemon-endpoint`, the wallet looks for
your account's node on its owner socket or pipe. A system service publishes
a loopback channel endpoint and its public bundle for local wallets.

To connect two machines, enable `rpc-listen` on the node. Export its public
bundle with `shekyl-cli [--network <network>] rpc bundle show` on the node and transfer the output
to the wallet over a trusted path. Supply that file and the channel endpoint
to the wallet. For example, with an onion forwarded to the node's listener:

```bash
./shekyl-cli --wallet-file ~/.shekyl/wallets/mainnet/mywallet.wallet \
    --daemon-socks 127.0.0.1:9050 \
    --daemon-bundle-file ~/.shekyl/my-node.bundle \
    --daemon-endpoint <onion-address>:11029
```

For a LAN connection, use the node's IP and channel port. The first channel
use creates an owner-only key for this OS account and shows its fingerprint.
On the node, run
`shekyl-cli [--network <network>] rpc client add <fingerprint> wallet`,
naming the wallet's network unless it is mainnet, then reopen the wallet
connection. The daemon uses the
enrolled permissions for the connection and checks every RPC call. You can set `rpc-key-file`
to select an existing account key. Two wallets may use the same node and
account key. The node sees their chain requests and signed submissions.

Each wallet manages its staking persona's Tor service and peer circuits.
The daemon endpoint and its optional SOCKS proxy configure wallet-to-node RPC.

### Understanding Bech32m addresses

Shekyl uses a segmented **Bech32m** address format with three parts:

1. **Classical segment** (`shekyl1...`) -- ~113 characters, contains Ed25519
   spend and view public keys
2. **PQC-A segment** (`skpq...`) -- contains part of the ML-KEM-768
   encapsulation key
3. **PQC-B segment** (`skpq2...`) -- contains the rest of the ML-KEM-768 key

The full address is approximately 2,030 characters. When sharing addresses,
use `address --out`, `make_uri`, or payment-request URIs — never retype it.

To see your address inside the wallet:

```
mainnet> address
```

By default this prints a **short display form** (the first 24 characters,
an ellipsis, and the last 12) plus the full length — enough to recognize
the address at a glance, and explicitly not valid for pasting.
`address --full` prints the whole string; `address --out <path>` writes it
to a new private file so the full form never has to transit terminal
scrollback or shell history.

---

## Sending and Receiving

### Receiving SKL

Your wallet has **one reusable primary address**. On-chain privacy comes from
per-output cryptography (stealth outputs, hybrid KEM) — **not** from generating a
new address for every sender. Reuse your address freely; rotation does not
improve chain privacy and is not recommended as default hygiene.

Display your primary address:

```
mainnet> address
```

(the short display form; `address --full` / `address --out <path>` for the
real string — see "Understanding Bech32m addresses" above).

**Merchants and invoicing:** create a **payment request** (amount, label,
optional expiry) and share a `shekyl:` URI with query parameters:

```
mainnet> request new <amount> <label> [--expiry <unix|1h|7d>]
mainnet> requests list [pending|matched|all]
```

Attribution is cooperative (off-chain label + optional on-wire `enc_label`
echo when the product flag is enabled). Unattributed inbound payments are
normal — funds are still yours; `history incoming --unattributed` lists
them. `make_uri` / `parse_uri` compose and decode `shekyl:` URIs directly.

**Separate contexts** (e.g. personal vs business) use **separate wallet
files** — deliberate opsec, not a casual default. There are no accounts or
subaddresses in the Shekyl model; payment requests carry the
per-payer/per-purpose attribution that subaddresses carried elsewhere.

### Checking your balance

```
mainnet> balance
```

shows the balance breakdown (spendable now vs still locked). `wallet`
prints a one-shot summary — height, balance, address — and `status` shows
wallet and daemon sync heights.

### Sending SKL

Basic transfer (one recipient per transaction):

```
mainnet> send <amount> <address>
```

The wallet automatically constructs an FCMP++ membership proof for each
spent input, signs with both Ed25519 and ML-DSA-65 (hybrid PQC), and
broadcasts the transaction.

**Priority** controls the fee (higher priority = higher fee = faster
confirmation). `--priority` takes `economy`, `standard`, or `high`.
The default is `standard`.

```
mainnet> send <amount> <address> --priority standard
```

**There is no offline ("air-gapped") signing workflow, by design.** An
FCMP++ membership proof needs the live curve tree, so an offline signer
cannot deliver the isolation such a workflow claims — the "cold" half
would still need current chain data to build a valid transaction. Cold
*storage* is the seed phrase on paper; a machine that signs is online.
Every `send` shows the built transaction (destination, amount, fee)
and waits for your confirmation before broadcasting — decline it and
nothing leaves the wallet.

### No sweep commands

The Monero-era sweep family (`sweep_all`, `sweep_below`, `sweep_single`,
`sweep_unmixable`) does not exist: with a single primary address, no
accounts, and no mixin rules there is nothing to consolidate toward. To
move your funds, `send` the amount `balance` shows as spendable.
(`stake collect` is staking-side: it returns what a released stake paid
to its exit keys to this wallet, the same drain the wallet sends by
itself while it is open.)

### Transaction verification and proofs

Prove to a third party that a payment was made. A multi-word `[message]`
binds into the proof; the verifier must supply the identical string.

A proof lives in a file. `prove` writes it to the absolute `<path>` you
name, readable by your account alone, and refuses a path that already
exists; `check` reads it from one. Send the file to the verifier. No
proof is printed or typed, and a line that puts a proof where the path
goes is not kept in command history. A reserve proof can run to about a
million characters, and it discloses what it proves to whoever holds it.

| Command | Description |
|---------|-------------|
| `prove payment <txid> <address> <path> [message]` | Prove a payment to `<address>` (sent or received; open wallet required) |
| `check payment <txid> <address> <path> [message]` | Verify a tx proof (no wallet needed) |
| `prove reserve [amount] <path> [message]` | Prove unspent reserve (omit the amount to prove the full balance) |
| `check reserve <address> <path> [message]` | Verify a reserve proof (no wallet needed) |

There is no `get_tx_key` / `check_tx_key`: the raw per-tx key is a bearer
credential over the whole transaction, so its export is rejected in the
proofs contract (WI-RPC-3) — the scoped `prove payment` / `check payment`
pair covers the use case.

### Transaction history

```
mainnet> tx list
mainnet> tx show <id>
mainnet> tx note <txid> <note>
mainnet> tx note <txid>
```

`tx list` lists recent transactions; `tx abandon <txid>` gives up on a
dispatched send (funds stay locked until the network is confirmed to have
dropped it).

### Fees

Check fee quotes and the size estimate:

```
mainnet> fee [--inputs N] [--outputs N]
```

V3 transactions are larger than legacy transactions due to FCMP++ proofs
and PQC authentication material. A typical 2-input, 2-output transaction is
approximately 23 KB. Fees scale with transaction size.

---

## Staking

Shekyl staking is **archival pay-for-service**. You bond SKL as on-chain
collateral backing archival service, and you earn a share of the block
reward-emission leg for the archival work your position verifiably performs.
There are **no duration tiers and no lock period** — those belonged to an
earlier claim-based design that was retired before genesis. The bond for a
reward stake is **0.75 SKL for each shard you hold**, the same for every
shard, so the smallest is one shard's bond plus the network fees
([`design/ARCHIVAL_BOND_SIZING.md`](design/ARCHIVAL_BOND_SIZING.md)). A
complete-tree stake, which earns nothing, posts a single 100 SKL bond. Your
principal stays yours the whole time; the bond is an honesty anchor
(slashable for misbehavior), not a custody transfer.
When you are done staking, `stake release` stops the stake. While it is open,
the wallet then posts the release and returns the collateral to your balance by
itself.

For the economic model, see
[`DESIGN_CONCEPTS.md`](DESIGN_CONCEPTS.md) §Component 3–4 and the canonical
specs [`V3_STAKER_ARCHIVAL.md`](V3_STAKER_ARCHIVAL.md) (mechanism) and
[`design/REWARD_EMISSION_LEG.md`](design/REWARD_EMISSION_LEG.md) (reward leg).
If you intend to *run* a staker, read the
[`STAKER_OPERATOR_GUIDE.md`](STAKER_OPERATOR_GUIDE.md) first — it covers the
timing and funding footguns that matter for your privacy.

> **What a stake commits you to.** You promise to keep some of the chain's
> history, in shards of 3 MB each, and to serve it over Tor whenever the
> network asks. The bond is 0.75 SKL for each shard. A shard that misses 11
> of its last 13 checked epochs (an epoch is about two weeks) loses its
> 0.75 SKL. The rest comes back after you release the stake and a cooldown
> of two epochs. The wallet shows you these terms, with the fees, before it
> sends anything.

### How it works

- **Activation is one-time.** You activate staking once; the wallet then posts
  your archival bond and runs the background scan that answers challenges and
  tracks your service. You do not hand control of your coins to anyone.
- **Reward is by verified serve-work, not by amount or duration.** The
  reward budget is divided among stakers in proportion to *capped* verified
  serve-work, so a larger position does not buy a proportionally larger share.
- **Rewards arrive automatically.** They are paid through the loud
  reward-emission leg (public amounts) and received to a firewalled pseudonym.
  There is no manual "claim" step: the open wallet submits the claim
  transaction itself once each reward epoch settles. Very small rewards are
  held until enough accumulate to be worth the network fee, and a wallet that
  was closed for a while claims its backlog shortly after you reopen it.
  The wallet submits signed claims to its configured node over the owner
  socket or an enrolled channel. The persona exchanges shards over its own Tor circuits.
- **Principal stays liquid.** You can release collateral by releasing, subject
  to a release cooldown. There is no fixed lock height to wait out.

### Wallet support today

The staking commands are in interactive `shekyl-cli` (type `help stake` —
or any staking command's name — for usage):

- **Read:** `stake` shows this wallet's posture and what is in progress.
  `stake balance` and `stake outputs` are the breakdowns.
- **Staking:** there are three ways to say how much. `stake add <amount>`
  takes as many shards as that money covers. `stake add --archival-size
  500GiB` takes as many as fit in the storage you offer. `stake join <id>...`
  takes exactly the shards you name (`shard list` shows them), and
  `--amount` puts more on them than they need. With the
  first two the wallet picks the shards at random and favours the ones that
  most need holders.
  Each shows the storage, the bond, the fees, the rule for losing it and the
  profit to expect, and asks before anything is saved.
  The wallet then collects everything the stake must keep, which can take a
  while, and `stake` shows how far it is. Once it has everything it sends
  the money, plus a randomized privacy amount that stays yours, to a new
  staking identity, and the bond is posted automatically once the network
  confirms the send. Each stake gets a new identity, and one can be starting
  at a time.
- **If the wallet closed, or fees rose, before the money was sent,** nothing
  has left your balance. `stake` says the stake is ready to fund: `stake
  confirm` shows the terms again at today's fees and asks. `stake cancel`
  ends a stake any time before it is funded.
- **On a new chain there may be nothing to hold yet.** The wallet says so,
  with the height at which the first shard is ready, and sends nothing.
- **Foundation nodes** add `--archival-complete-tree` to `stake add`, which
  states the terms and requires the phrase `serve without reward`: typed at
  the prompt, or ending the line as `--archival-acknowledge serve without
  reward` in a script. Unbounded disk, no reward. No startup option stakes.
- **Release:** a stake comes back whole, with what it earned, after its
  release; no part of it can be moved back earlier. `stake release` stops the
  stake for good. While it is open, the wallet posts the release once the
  waiting period ends and then returns the collateral by itself; `stake
  collect` does that last step on request. `stake exit` and `unstake` name
  `stake release` and do not run. The wallet-rpc method is still `unstake`.
- **Work in progress and endings:** `stake` also lists each stake, reward
  claim, return or release still in progress, and how each last ended if it
  did not complete, with the amount each one holds. A node can refuse one; it
  is then never sent again, and the record stays until the
  height `stake` shows, because only the chain can say whether it was mined.
  If it was not, what it holds comes back on its own after that height, with
  nothing to do and no fee. A zero-fee reward claim holds nothing. Once you have
  read the endings `stake` showed, `stake acknowledge <stake|claim|return|release>`
  clears those of that kind; an ending that arrives later stays until you
  have seen it. A stake whose set-aside funds were all spent without the
  stake confirming is kept, not withdrawn, and the wallet raises an alarm:
  check its logs.

**Wallet RPC** exposes the same verbs (`stake`, `get_staked_balance`,
`get_staked_outputs`, `staking_info`, `unstake`, `collect_unstaked`,
`acknowledge_staking_outcome`); reward-related reads
never conflate bonded principal with received rewards. **The desktop GUI**
exposes staker activation directly.

### Privacy considerations

- **Bond-post timing is a privacy surface, and the wallet handles it for
  you.** The wallet draws a randomized entry standoff before posting your bond;
  do not override, batch, or schedule bond-posts to a clock or an external
  event (see the operator guide's footguns).
- **Reward reception is firewalled.** Emission-leg rewards are attributed to a
  pseudonym, keeping your archival identity separate from your spending
  identity — provided you do not defeat the firewall by funding or draining
  through linked events.

---

## Mining

Mining secures the network and earns you block rewards. Shekyl uses
**RandomX v2**, an algorithm designed for ordinary CPUs.

The commands below run the node's **built-in miner**. It is the same
code the node uses to check blocks, so it is always correct, but it is
tuned for checking one block at a time, not for hashing as fast as your
CPU can. It is fine for testing, for a small contribution, or for
learning the flow. If you want more hashrate, run a **dedicated miner**
as a separate program that uses **this node's** block template. A miner
built for another coin (including stock Monero XMRig) will not produce
blocks this network accepts. `shekyl-cli mine start` prints that
reminder when the built-in miner starts.

### From the wallet

```
mainnet> mine start          # default threads: min(cores, 4)
mainnet> mine start 8        # explicit thread count
mainnet> mine status         # active/idle, threads, hash rate
mainnet> mine stop
```

`start_mining`, `stop_mining`, and `mining_status` name the lines above and
do not run. Mining on a running daemon is `mine start`, `mine stop` and
`mine status` in `shekyl-cli`.

These commands **control** mining on the connected daemon — the daemon
still does the hashing (no RandomX runs in the wallet process), and the
daemon owns the mining threads, so mining keeps running after you close
the CLI. Rewards pay the daemon's `mine-address`. The shell sends only
the thread count; you do not pass an address.

`mine` does not require an open wallet. It does require a leg that holds
the mining grant and a daemon on the same network as the CLI. The silent
default is this computer's node, reached on its own socket (or, for a node
run as a service, its enrolled loopback channel). A remote `--daemon-endpoint` is
allowed: `mine start` reminds you that mining will run on that machine's
CPU, then continues.
If the daemon is still syncing, `mine start` refuses — the daemon will not
mine until it has caught up.

### Mining from start

To mine from the moment the daemon starts, turn the miner on and give it
the address it pays; `mine-threads` is the thread count (`auto`, the
default, is one per core, and a count above the machine's is refused
before the daemon starts):

```bash
./shekyld --mine on --mine-address <address> --mine-threads 2
```

The same rows go in the configuration file. `mine-address` alone starts
nothing: the daemon holds the address for `start_mining` (or
`shekyl-cli mine start`) to use later. `mine = on` without an address is
refused before the daemon starts. The start-up configuration line shows
the address shortened to its first and last eight characters.

The miner mines only on a chain the node knows to be synced. A node that
is alone on its network with `clearnet` or `tor` on has no view of that
network and never counts itself synced: the start announces `mining: the
miner waits for a view of the network …`, `mining_status` reports
`no_template` with `mine.syncing` (`no_view`), and the height does not
move. That is the rule, not a fault. To mine alone — a fresh regtest, a
single-machine test — declare it: turn both connectors off,

```bash
./shekyld --network regtest --clearnet off --tor off \
  --mine on --mine-address <address>
```

or name the whole network with `p2p-closed-peer`, which counts the node
synced while none of its named peers is up. `dev-sync` is not this lever:
it only stops the node asking peers for blocks, and a node with a
connector on still has a network it could be behind.

### The 60-block lock

Mined coins are **locked for 60 blocks** (~2 hours) before they become
spendable. This protects against chain reorganisations that could
invalidate the coinbase.

### Coinbase PQC

When your daemon mines a block, the coinbase transaction automatically
performs ML-KEM self-encapsulation to generate per-output PQC keys for
the reward. This happens transparently -- no configuration needed.

---

## PQC Multisig

Shekyl's multisig requires M-of-N participants to authorise a spend. It
uses the same hybrid Ed25519 + ML-DSA-65 signature scheme as single-signer
transactions, with a maximum of 5 participants.

### How it works

All multisig coordination happens **off-chain** using file exchange. On-chain,
the FCMP++ membership proof uses a single classical key -- the M-of-N
threshold lives entirely in the PQC auth layer.

1. **Build:** The coordinator creates the transaction body and FCMP++ proof.
2. **Export:** The coordinator exports a signing request file (JSON) for
   each signer to review.
3. **Sign:** Each of the M required signers independently produces a hybrid
   (Ed25519 + ML-DSA-65) signature over the canonical payload.
4. **Assemble:** The coordinator collects all M signature files, assembles the
   `pqc_auth` container, and broadcasts the transaction.

### Planned wallet-RPC surface

These methods are the v31 design's shape and are **not yet in the wallet-RPC
contract registry** (`docs/api/wallet_rpc.yaml`); they land with the
multisig implementation:

| Method | Description |
|--------|-------------|
| `create_pqc_multisig_group` | Create a group with N total, M required, participant keys |
| `get_pqc_multisig_info` | Check if wallet is part of a multisig group and its parameters |
| `export_multisig_signing_request` | Export a transaction for co-signers |
| `sign_multisig_partial` | Produce a partial signature over the signing request |
| `import_multisig_signatures` | Import M signatures and assemble the final transaction |

### Transaction size

Each additional signer adds roughly another hybrid key + signature of
authentication material (~5.4 KB solo baseline via `pqc_auth_weight()`).

| Configuration | Auth Size | vs. Single |
|---------------|-----------|------------|
| Single signer | ~5.4 KB | baseline |
| 2-of-3 | ~12.8 KB | ~2.4× |
| 3-of-5 | ~20.2 KB | ~3.7× |
| 5-of-5 | ~27 KB | ~5.0× |

Whole-tx weights (FCMP++/Bp+/KEM dominate) are closer to ~2.4× solo for
5-of-5 — see `V3_ROLLOUT.md`. The cap is
`MAX_MULTISIG_PARTICIPANTS = 5` (MSW-G).

### Use cases

- **Treasury management:** 2-of-3 or 3-of-5 ensures no single person can
  spend development or community funds.
- **Staking security:** A bonded archival position keeps significant
  collateral committed over a long service life and is slashable for
  misbehavior, so controlling it with a single key is a single point of
  failure. Use multisig to protect the keys that control bonded value.
- **Inheritance and recovery:** 2-of-3 where the owner holds two keys and a
  trusted party holds one.
- **Escrow:** Buyer, seller, and arbitrator each hold a key in a 2-of-3.

---

## Anonymity Networks (Tor)

> **Status: Experimental.** There are known metadata leak vectors. See
> [ANONYMITY_NETWORKS.md](ANONYMITY_NETWORKS.md) for the full threat matrix.

> **Tor hides your IP address from peers, not when you send.** Someone
> watching your connection to the Tor network can tell when your node sends
> its own transaction. Running a Tor relay does not change that
> ([TOR_RELAY.md](TOR_RELAY.md)). Cover traffic is being redesigned
> ([design/TOR_COVER_POSTURE.md](design/TOR_COVER_POSTURE.md)).

Shekyl can broadcast transactions over Tor so that peers do not learn
your IP address from your transactions. I2P is not a network this
daemon dials. Regular block sync and peer communication still uses IPv4
to resist Sybil attacks.

### Daemon: Tor

The Tor connector is on by default: `tor = managed` runs the bundled Tor
(`tor-file` names the binary). On FreeBSD it runs the tor the system's
packages install instead (`pkg install tor`), checked before every start.
To use a Tor you run, name its SOCKS
endpoint and, to be reachable over Tor, your onion service and the local
endpoint it forwards to:

```bash
./shekyld --tor operator --tor-socks 127.0.0.1:9050 \
    --tor-onion <your-onion>.onion:11021 --tor-onion-listen 127.0.0.1:11021
```

`--tor off` is clearnet only.

### Wallet through Tor

```bash
./shekyl-cli --wallet-file ~/.shekyl/wallets/mainnet/mywallet.wallet \
    --daemon-bundle-file ~/.shekyl/my-node.bundle \
    --daemon-socks 127.0.0.1:9050 \
    --daemon-endpoint <onion-address>:11029
```

The daemon must expose a hidden service for RPC (separate from the P2P
hidden service). The wallet still states at startup that the daemon's
operator sees what it asks for — true of your own node too; see
"Connecting to a daemon".

### Key behaviours

- When any anonymity mode is active, your node offers its own transactions
  **only** to peers on anonymity networks, as a stem.
- If no anonymity peer is available at all, the transaction is **held** until
  one is.
- If the stem cannot be sent (the peer is not reading) or goes silent (the
  peer stops passing it on), your node waits a random time and then treats
  your transaction as it treats any transaction it relays. It tries its second
  stem when it has one. When that fails too, or there is none, it broadcasts
  the transaction to all its peers, **clearnet included**. With a single onion
  peer there is no second stem. The broadcast looks the same as any relayed
  transaction's whose stem failed.
- A transaction's send is a burst on your node's Tor connection, and today
  nothing hides it, a relay included (see the note at the top of this
  section).

### If Tor is blocked or down

When your node cannot reach the Tor network, because your network blocks
Tor or Tor itself is down, it says so: "This node cannot reach the Tor
network." Connections Tor already has open may still carry your
transactions for a while, and the node says when they do; once none is
left, it holds your own transactions and says that instead. A transaction
already handed to a Tor peer goes on as "Key behaviours" above describes.
The node never changes its own settings to send another way: whoever could
block your Tor would then choose how you send. First check the date and
time on the computer it runs on, then its firewall or network. Then there
are three choices:

- **Wait.** The node keeps trying to reach Tor. A transaction it holds
  waits until Tor is back.
- **Run your own Tor with a bridge**, and point the node at it with
  `tor = operator` (see "Daemon: Tor" above). A bridge is a Tor relay that
  is not listed publicly, so a network that blocks Tor may not block it.
  The Tor Project's guide,
  [using bridges with Tor](https://support.torproject.org/little-t-tor/circumvention/using-bridges/),
  says where to get bridges and how to set them in your Tor's
  configuration. Shekyl has no bridge settings and ships no bridges: the
  bridge is set in your Tor, not in the node. Changing the setting
  restarts the node, which empties its pool; your wallet, while it stays
  open, offers a payment it was holding again, and it goes out over your
  Tor.
- **Turn Tor off**, with clearnet on, and send over the open network. Before
  you do, know what happens to a payment the node is holding: restarting
  the node with `tor = off` empties its pool, and your wallet, while it
  stays open, offers that payment again, and it goes out over the open
  network without asking you again. To decide one by one, close the wallet
  before the restart: a wallet opened afterwards asks before it sends an
  earlier payment again. Then set `tor = off` (with `clearnet = on`, the
  default). The link is encrypted, but the peers your node connects to will
  see your address, and someone watching your network line may tell when
  you send.

An open wallet offers a held payment again by itself only when that
session sent it, the wallet still has its signed copy, and the node was
not already holding it past its time. Otherwise the wallet lists it among
its held sends and asks you first, and your resend goes the way the node
is then set. A stake's own transactions (its bond, claims, exit and drain)
are not covered by this: one the node had accepted before the restart is
not offered again while the wallet stays open.

The node's status offers the last two choices as its fixes, in the same
words; it applies neither.

---

## Network Selection

Shekyl runs four networks. Use the right one for your purpose:

| Network | Option | P2P Port | RPC Port | Use |
|---------|--------|----------|----------|-----|
| Mainnet | none: the default | 11021 | 11029 | Production -- real money |
| Testnet | `--network testnet` | 12021 | 12029 | Protocol experiments |
| Stagenet | `--network stagenet` | 13021 | 13029 | Integration testing (exchange, wallet) |
| Regtest | `--network regtest` | n/a | n/a | Local deterministic testing |

Every program runs on mainnet unless `--network` names another network,
so on mainnet you never give it. The daemon and the wallet must run on the
same network; on any other network, give both the same `--network`:

```bash
./shekyld --network testnet
./shekyl-cli --network testnet
```

The wallet keeps the networks from mixing on its own:

- Wallet files live in a **per-network directory**
  (`~/.shekyl/wallets/testnet/`), so a testnet wallet can never shadow a
  mainnet one.
- The prompt names the network (`testnet:miner>`), so you always know
  which money you are holding.
- The default daemon address follows the flag (`127.0.0.1:12029` on
  testnet), and `mine start` refuses if the daemon reports a different
  network than the CLI was started with.

Switching networks is a restart (`exit`, then start again with the other
network) — a deliberate speed bump between test money and real money.

---

## Post-Quantum Security

Every Shekyl transaction is protected by two layers of cryptography:

1. **Ed25519** -- a battle-tested classical signature algorithm.
2. **ML-DSA-65** (FIPS 204) -- a NIST-standardized post-quantum lattice-based
   signature at security level 3.

Both signatures must be valid for a transaction to be accepted. An attacker
would need to break both classical and post-quantum assumptions
simultaneously.

Additionally, each output has its own post-quantum keypair derived through
a **hybrid KEM** (X25519 + ML-KEM-768). When someone sends you coins, the
transaction includes an encrypted key exchange that produces a unique
ML-DSA-65 signing key for that output. Compromising one output's key does
not affect any other.

All of this happens automatically. You do not need to enable anything or
understand the cryptographic details. The wallet handles key generation,
encapsulation, signing, and verification behind the scenes.

For the full technical specification, see
[POST_QUANTUM_CRYPTOGRAPHY.md](POST_QUANTUM_CRYPTOGRAPHY.md).

---

## Wallet RPC Server (`shekyl-wallet-rpc`)

`shekyl-wallet-rpc` is the JSON-RPC server behind every Shekyl wallet
client: `shekyl-cli` hosts one in-process for you over a private local
endpoint, so most users never start it directly. Run it yourself for
tooling that speaks JSON-RPC over HTTP, or to serve several wallets from one
process. The contract is `docs/api/wallet_rpc.yaml`; the flag reference is
`docs/EXECUTABLES.md` §3.

### Launching

```bash
./shekyl-wallet-rpc \
    --wallet-dir /path/to/wallets \
    --rpc-listen 127.0.0.1:29500 \
    --daemon-bundle-file ~/.shekyl/my-node.bundle --daemon-endpoint 127.0.0.1:11029
```

Login names and passwords live in the configuration file
(`rpc-username`, `rpc-password`), never on a command line.

### Key options

The full list is [`docs/generated/shekyl-wallet-rpc_options.md`](generated/shekyl-wallet-rpc_options.md).

| Option | Description |
|--------|-------------|
| `--wallet-dir <path>` | Directory of wallet files; `create_wallet` / `open_wallet` work here |
| `--rpc-listen <addr>` | A numeric `IP:PORT` (default `127.0.0.1:29500` unless `--rpc-socket-file` is given, which is listened on in its place; IPv6 as `[::1]:29500`; hostnames are not resolved). Wildcard addresses (`0.0.0.0`, `::`, `[::]`) are **refused**. Only loopback addresses are accepted |
| `--rpc-socket-file <path>` | A Unix socket in place of `rpc-listen`. Its directory must be yours alone: it is made 0700 if missing, and one that group or others can enter is refused |
| `rpc-username`, `rpc-password` | HTTP basic auth, set together in the configuration file only. Optional on local connections |
| `--daemon-endpoint <ip:port or onion:port>` | Your node's RPC address. Unset, this computer's node on `--network`. A daemon that is not loopback is disclosed at startup, through a proxy or not (see "Connecting to a daemon" above) |
| `--daemon-bundle-file <path>` | Public bundle exported by the named node |
| `--rpc-key-file <path>` | Use this owner-only account key for enrollment |
| `--daemon-socks <ip:port>` | Route the daemon connection through a SOCKS5 proxy, which resolves names |
| `--network <name>` | `mainnet` (default), `testnet`, `stagenet` or `regtest` |
| `--config-verify` | Check the configuration as a start would, print the effective configuration, and exit |

The wallet RPC accepts local connections only. To reach it from another machine, forward the local listener through your own encrypted transport, such as SSH or WireGuard. On the local listener it answers only requests whose `Content-Type` is
`application/json` (anything else gets HTTP 415): that is what stops a web
page in your browser from driving the wallet on `127.0.0.1` — every real
client sends it anyway — and, when you run without a login, it answers
only to its IP address or `localhost`, not to a hostname a web page could
have pointed at your machine (HTTP 421). Each refusal is a JSON-RPC error
whose diagnostic names it: `rpc.request.media-type` or `rpc.request.host`.

### Method categories

All methods are called via `POST /json_rpc`. The specified surface (per the
contract's `x-shekyl-method-registry`):

- **Wallet lifecycle:** `create_wallet`, `restore_wallet`, `open_wallet`,
  `close_wallet`, `change_password`, `get_wallet_info`
- **Balance and address:** `get_balance`, `get_primary_address`
- **Sending:** `build_pending_tx`, `submit_pending_tx`,
  `discard_pending_tx`, `abandon_tx`, `estimate_tx_size_and_weight`,
  `get_default_fee_priority`
- **History:** `get_transfers`, `get_transfer_by_id`, `set_tx_note`,
  `get_tx_note`
- **Sync:** `refresh`, `rescan_blockchain`, `get_height`, `get_version`
- **Payment requests and URIs:** `create_payment_request`,
  `list_payment_requests`, `make_uri`, `parse_uri`
- **Staking:** `stake` (funds a new persona and plans its bond in one
  call), `get_staked_balance`, `get_staked_outputs`, `staking_info`
  (reads); `unstake` and
  `collect_unstaked` (the composed exit, PR-C); `acknowledge_staking_outcome`
  (clears an ending `staking_info` reports). There is no `claim` RPC — emission claims are
  engine-side automation, and that name is rejected, not reserved. There is
  no `stake_in` either: `stake` does the funding, and that name is rejected.
  `drain` and `get_drain_balance` are rejected too: a stake's money comes back
  after its exit, through `unstake` and `collect_unstaked`.
- **Proofs and signing:** `get_tx_proof`, `check_tx_proof`,
  `get_reserve_proof`, `check_reserve_proof`, `sign_message`,
  `verify_message`

There are **no wallet-RPC mining methods**: the daemon does the hashing,
and mining is controlled through the daemon's own restricted-off endpoints
(which the `shekyl-cli` `mine` verbs drive). Monero-era names the registry
refuses outright — `get_tx_key`/`check_tx_key`, spend proofs,
`sweep_*`/accounts, cold-signing export/import — are recorded as REJECTED
in the contract so they cannot be silently re-minted.

For the full RPC reference, see the wallet-RPC contract
[`docs/api/wallet_rpc.yaml`](api/wallet_rpc.yaml).

---

## RPC Tunnel (`shekyl-rpc-tunnel`)

`shekyl-rpc-tunnel` lets a program on one computer, such as a miner or a
script that speaks JSON-RPC over HTTP, use a node on another. The tunnel
holds its own key, which the node's operator enrolls for the grants the
program needs (`shekyl-cli [--network <network>] rpc client add <fingerprint>
--ceiling <grant>`, one `--ceiling` per grant). It
carries each request to the node over the node's encrypted channel and
listens on this computer for the programs it serves, on one of:

- a socket in a directory only its account can enter (`listen-socket-file`),
  on Linux, macOS and FreeBSD;
- a named pipe for the accounts you list (`listen-pipe` and
  `listen-pipe-account`), on Windows;
- a loopback address and port (`listen`), on every platform.

Its options are
[`docs/generated/shekyl-rpc-tunnel_options.md`](generated/shekyl-rpc-tunnel_options.md).

Whatever reaches the tunnel's listener acts with the grants its key is
enrolled for, so enroll it for the fewest its programs need. Every program
on the computer, every user's included, can reach the loopback port. There
the tunnel answers only requests whose
`Content-Type` is `application/json` and that are addressed to its IP
address or `localhost`, as the wallet RPC does, so a web page in your
browser can neither drive the node through it nor read its answers. Where
your program can use a socket or a pipe, prefer it.

The tunnel serves four connections at a time. A fifth is not closed: it
waits for a place, for as long as the program's own timeout allows.

**Run it as a service.** Run by hand, the tunnel runs as you. Under the
account that runs a node it could read that account's files, the node's
console key among them, and the grants you enrolled it for would no longer
limit what a fault in it could do. As a service it has an account of its
own, which cannot read a node's files. The Linux packages and the FreeBSD
archive carry the service's unit and script; Windows and macOS are below.

**On Windows**, from an elevated PowerShell:

```powershell
shekyl-cli service tunnel install
```

Add `--network <network>` when the node is not on mainnet. It installs the
service `shekyl-rpc-tunnel`, makes its key, and prints the key's
fingerprint and the steps left:

1. On the node, enroll the fingerprint for the grants its programs need.
2. Save what `shekyl-cli rpc bundle show` prints on the node as a file in
   `%ProgramData%\shekyl-tunnel`.
3. Write the settings file the install names in that directory. This one
   lets two accounts use a mainnet node:

   ```toml
   daemon-endpoint = "192.0.2.10:11029"
   daemon-bundle-file = 'C:\ProgramData\shekyl-tunnel\node.bundle'
   listen-pipe = true
   listen-pipe-account = ['MINER-PC\alice', 'NT SERVICE\miner']
   ```

4. Start it: `Start-Service shekyl-rpc-tunnel`. It starts by itself after
   a reboot from then on.

Create both files in the directory or copy them there. A file moved in
keeps its old access list, and the service cannot read it.

A program on one of those accounts sends JSON-RPC over HTTP to
`\\.\pipe\shekyl-rpc-tunnel-mainnet` (the name ends in the network).
Windows refuses any other account, and any other computer, when it opens
the pipe. Give each account its whole name; a group's name lets in its
members. While four connections are open, opening the pipe fails with
"all pipe instances are busy" (`ERROR_PIPE_BUSY`, 231): the program waits
with `WaitNamedPipe` and opens it again, which many libraries' connect
calls do for it.

A tunnel that cannot start says why in `shekyl-rpc-tunnel-<network>.log`
in the same directory. Windows starts it again twice, then leaves it
stopped. `shekyl-cli service tunnel remove` removes the service and keeps
its directory; with `--data` the directory goes too, with the key, so
revoke its enrollment on the node. The installer stops the tunnel for an
upgrade and starts it again if it was running, and the uninstaller removes
it and asks whether to delete its directory.

**On macOS**, from the unpacked release archive, with the node's network:

```bash
sudo ./launchd/shekyl-rpc-tunnel-install mainnet
```

The first run makes the hidden account `_shekyl-tunnel`, its directories
and its key, prints the fingerprint and the steps left, and installs no
service yet. Enroll the fingerprint on the node, put the node's bundle and
the settings file `shekyl-rpc-tunnel.toml` in `/etc/shekyl-tunnel` with the
commands it prints, and run it again: it installs the service
`org.shekyl.rpc-tunnel` and starts it. Settings the tunnel refuses are
named there and then, and the installed service is left as it was. Its log
is in
`/var/log/shekyl-tunnel`, where `launchd.log` holds a failed start's
reason; a failed tunnel is started again every 30 seconds. To upgrade, run
the new archive's `shekyl-rpc-tunnel-install`.

The service's programs use a loopback port: its settings name `listen`. A
socket would be in a directory only `_shekyl-tunnel` can enter.

---

## Security and Backup

### Your mnemonic seed

Your 24-word BIP-39 seed phrase is the **only** way to recover your
wallet. No company, no foundation, no developer can recover it for you.

The seed is shown **exactly once**, when the wallet is created or
restored; there is no `seed` command to redisplay it afterwards (see "No
secret export" below). If you did not record it then, and the wallet file
is still healthy, create a new wallet and transfer the funds to it.

If you opted in to a BIP-39 passphrase at creation time, the seed words
alone are not sufficient -- you must also retain the passphrase. There
is no on-device "encrypted seed" variant; the passphrase is never
stored.

**Write your seed on paper. Store it offline. Never share it.**

### No secret export, no view-only wallets

The wallet deliberately has **no secret-egress surface**: there are no
`viewkey` / `spendkey` display commands, no key-image export, and no
view-only ("watch-only") wallet variant. Your seed backup is shown exactly
once, at create/restore time — everything else derives from it. Under
FCMP++ a view key is not a chain-scanning credential the way it was in
CryptoNote-era coins, so a view-only wallet would not deliver the
third-party-auditor use case; balance disclosure to a third party is
served by reserve proofs (`prove reserve` / `check reserve`)
with scoped, cryptographic disclosure instead of a standing credential.

### Changing your password

```
mainnet> wallet password
```

prompts for the current password, then the new one twice.

### Moving a wallet

A wallet is more than its `<name>.wallet` file. It is exactly the names
in this table. A name that only starts the same way, such as
`<name>.wallet2.wallet`, is another wallet's:

| Name | What it holds |
|---|---|
| `<name>.wallet.keys` | the wallet's keys, sealed by your password |
| `<name>.wallet` | the wallet's records |
| `<name>.wallet.txkeys` | the keys that prove your payments |
| `<name>.wallet.pscan` | a staker's scan progress |
| `<name>.wallet.pending` | a staking step not yet sent |
| `<name>.wallet.outcomes` | how your staking steps ended |
| `<name>.wallet.multisig` | a group wallet's signing records |
| `<name>.wallet.pstore` | what a staker serves to the network |
| `<name>.wallet.curvetree` | the chain data your sends need |
| `<name>.wallet.tor` (a folder) | the wallet's own Tor state |

A wallet has only the ones it uses. To move a wallet to another folder or
name:

1. Close it (`wallet close`, or stop the program that has it open).
2. Check that no name in the table, with the new `<name>`, is already at
   the new place. If one is, it belongs to another wallet: choose another
   name, and never move onto it.
3. Rename or move **every** name in the table that is there, giving each
   the same new `<name>`.
4. Open it from its new place.

If this wallet stakes, it answers for its shards only while it is open.
Keep the move short, and open it again as soon as its files are in place.

Never copy a wallet to move it: two copies are two wallets that each keep
records the other never sees. If you leave `<name>.wallet.txkeys` behind,
the wallet opens but cannot prove the payments it sent until the file is
back beside it.

---

## Troubleshooting

### Daemon won't sync

- **Firewall:** Ensure port 11021 (P2P) is open for inbound connections.
  The outbound count is a protocol constant, not an option: a node that
  takes no inbound still syncs over the peers it dials. The daemon's
  "p2p inbound state" log line says how many inbound connections it holds.
- **Disk space:** A full node needs ~50 GB. There is no pruning flag. The
  stripe engine was deleted 2026-09-21 (`PDM-Q7`); uniform archival discard
  has not landed (S-PRUNE, `docs/design/DRS_E1_SPRUNE.md`).
- **Damaged chain store:** there is no command that rolls blocks back. If
  the daemon refuses to open its store, stop it, delete `chain.db` and
  `pool.db` from its data directory, and start it again: it downloads the
  chain from peers. Leave the rest of the data directory in place.

### Wallet balance is wrong or zero

- **Not synced:** Run `wallet refresh`. `status` shows the wallet's
  height next to the daemon's — make sure the daemon is fully synchronised
  first.
- **Full rescan:** `wallet rescan` rebuilds your transaction history from the
  chain (transaction keys, notes, payment requests and staking records are
  kept). This can take a while. `wallet rescan hard` is the same rescan.

### Transaction not confirming

- Make sure the daemon is synced (`status` in the wallet shows both
  heights; `chain` and `sync status` in `shekyl-cli` show the daemon's
  connections and sync state).
- The transaction pool can be checked with `txpool list` in `shekyl-cli`.
- Check the transaction's state with `tx list` / `tx show <id>`
  in the wallet. A dispatched send that the network has dropped can be
  given up with `tx abandon <txid>`.

### Reading logs

Increase daemon verbosity for debugging:

```bash
./shekyld --log-level debug
```

Or change it at runtime from `shekyl-cli`:

```
option set log-level debug
```

`shekyl-cli` logs to stderr only (warnings and up by default; tune with
`--log-level`, see "Logging" below). It writes no log file unless you name
one, so nothing about your wallet activity lands on disk beside the wallet.

---

## Logging

Every Shekyl binary logs through the `shekyl-logging` crate, built on
[`tracing`] and [`tracing-subscriber`]. How you set the level depends on
the binary.

### For operators

**`shekyld`** takes its levels from its configuration, never from the
environment:

- `log-level` is the base level: `error`, `warn` (the default), `info`,
  `debug` or `trace`.
- `log-category` sets a level for one subsystem, as `subsystem=level`.
  Each binary takes the subsystems it writes lines under. `shekyld` takes
  `daemon`, `p2p`, `sync`, `chain`, `txpool`, `relay`, `rpc`, `tor`,
  `miner`, `notify` and `archival`. A subsystem the binary writes nothing under, such
  as `wallet` on `shekyld`, is refused with the binary's name; any other
  word is refused too. Both refusals come when the configuration is read,
  and both list the keys the binary takes. For example, in
  `shekyld-<network>.toml`:

  ```toml
  log-level = "info"
  log-category = { p2p = "debug", tor = "trace" }
  ```

  Both are runtime options, so a change takes effect without a restart.

`shekyld` writes standard error and its log file (`log-file`, by default
`shekyld-<network>.log` in the network's data directory). `log-size-max`
bounds the disk the live file and its archives use together. The file and
every archive are created with POSIX mode `0600`.

**`shekyl-cli` and `shekyl-wallet-rpc`** take the same four options, on
the command line or in their configuration files, and read no environment
variable:

```bash
shekyl-cli --log-level info --log-category wallet=debug balance
shekyl-wallet-rpc --log-level info --log-category rpc=debug \
    --log-file /srv/shekyl/logs/wallet-rpc.log
```

`log-category` takes each binary's own subsystems: `shekyl-cli` takes
`daemon`, `p2p`, `chain`, `rpc` and `wallet`, and `shekyl-wallet-rpc`
takes `daemon`, `chain`, `rpc` and `wallet`. `wallet` covers the wallet's
own crates. The default level is `warn`. `shekyl-rpc-tunnel` takes the
same four options, and its `log-category` takes `daemon` and `rpc`.

**Neither wallet binary writes a log file unless you name one with
`--log-file`.** A wallet's log can say which wallet ran and when, so it is
not written to disk by default. A named file is created `0600` in a
directory made `0700`, and `log-size-max` bounds the file and its archives
together.

Lines are `tracing-subscriber`'s format: an RFC 3339 UTC timestamp, the
level as a full word, and the target.

### For integrators

The `shekyl-logging` crate is the hinge. Read
[`rust/shekyl-logging/README.md`](../rust/shekyl-logging/README.md)
before writing a new Rust binary; in particular, note the `LoggerGuard`
footgun (dropping the guard silently loses buffered events; the crate
uses `#[must_use]` and a workspace-wide
`clippy::let_underscore_must_use = "deny"` lint to catch the common
shape). A subsystem's targets are listed in
`rust/shekyl-logging/src/subsystem.rs`; a crate rename changes that list,
never an operator's configuration.

[`tracing`]: https://docs.rs/tracing
[`tracing-subscriber`]: https://docs.rs/tracing-subscriber

---

## Glossary

| Term | Meaning |
|------|---------|
| **Address** | Your Bech32m-encoded public identifier for receiving SKL. Contains both classical (~113 char) and PQC (~1,750 char) key segments. Safe to share. |
| **Atomic unit** | The smallest unit of SKL. 1 SKL = 1,000,000,000 atomic units. |
| **Block** | A bundle of transactions added to the blockchain roughly every 2 minutes. |
| **Block height** | The sequential number of a block, starting from 0. |
| **Block reward** | New SKL created and given to the miner who finds a valid block. |
| **Config file** | A TOML file (`/etc/shekyl/shekyld-<network>.toml` by default) holding daemon options under their command-line names, or another file named with `--config-file`. |
| **Daemon** | The background program (`shekyld`) that connects to the Shekyl network and maintains the blockchain. |
| **Difficulty** | A measure of how hard mining puzzles are. Adjusts automatically to target ~2-minute blocks. |
| **Emission** | The schedule by which new SKL is created. The total supply is mathematically capped. |
| **FCMP++ membership proof** | A zero-knowledge proof that the spent output exists in the full UTXO set. The proof does not identify which output, transactions publish no per-output value derived from the key a spend reveals, and amounts and recipients remain hidden. (A pre-genesis defect, `PL-D1`, briefly published such a value; `PL-D3` closed it on 2026-09-14, before launch, by publishing a blinded commitment instead — one only the proof itself can check, without revealing it.) |
| **Hybrid signature** | Two signatures on every transaction: Ed25519 (classical) and ML-DSA-65 (quantum-resistant). |
| **Key images** | Cryptographic markers that prevent double-spending. Derived and tracked internally by the wallet; there is no export surface. |
| **KDF rounds** | Key derivation function iterations; higher values make wallet password brute-forcing harder. |
| **Mnemonic seed** | The 24 BIP-39 words that fully restore your wallet (plus your passphrase, if you opted in to one). Treat as a master password you can never change. |
| **ML-DSA-65** | A quantum-resistant signature algorithm standardized by NIST (FIPS 204). |
| **Privacy** | FCMP++ proofs, stealth addresses, and per-output PQC keys (hybrid X25519 + ML-KEM-768) hide who sends, who receives, and how much. Automatic. |
| **Pruning** | Removing old prunable transaction data to reduce storage. The node can still verify new blocks. |
| **RandomX** | Shekyl's mining algorithm, designed for regular CPUs. |
| **RPC** | Remote Procedure Call -- the JSON-based API exposed by the daemon and wallet RPC server. |
| **Staking** | Locking SKL for a period to earn yield from the emission pool. |
| **Stealth address** | A one-time address generated for each transaction so only sender and receiver know the destination. |
| **Payment request** | A merchant invoice record (amount, label, expiry) tied to your primary address — replaces per-sender subaddress rotation. |
---

## Getting Help

- **In-repo documentation:** Browse the
  [docs/ directory](./)
  or the [online documentation browser](https://shekyl.org/resources/documents).
- **GUI wallet guide:**
  [USER_GUIDE.md](https://github.com/Shekyl-Foundation/shekyl-gui-wallet/blob/main/docs/USER_GUIDE.md)
  covers the same features from the graphical interface.
- **Source code:** [shekyl-core on GitHub](https://github.com/Shekyl-Foundation/shekyl-core)
- **Built-in help:** Run `shekyld --help` or `shekyl-cli --help`. Daemon
  commands are `shekyl-cli` words.

---

*This guide covers Shekyl CLI tools v0.4.x. TransactionV3 with FCMP++
membership proofs and hybrid PQC spend authorization is the required
transaction format on the rebooted chain.*
