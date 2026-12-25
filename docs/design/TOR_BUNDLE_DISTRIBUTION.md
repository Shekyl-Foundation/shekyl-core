# Tor bundle distribution — Tor by default, declined only explicitly, and shipped in every artifact

**Status: RULED 2026-10-06 — ratified as a whole by Rick; §5 step 1 (Linux)
and step 2's Windows and macOS halves are implemented; step 2's GUI
installers (TB-12) and step 3 are not. Update 2026-10-24: riscv64 Linux
left the release matrix (CA-1); its pin row stays `Unavailable` with
`switched_off` so a source build compiles, and it is not a TB-4 gap. The
open `Unavailable` gap is FreeBSD. Update 2026-12-24 (Rick): FreeBSD takes
the middle way, TB-14: the operator installs tor from FreeBSD's packages and
Shekyl runs it as a managed Tor. Built: the `System` disposition, the
check that replaces the pin, and the 0.4.9.2 floor (§5b).** He ratified the rows as they stood at
`4ad467800`, with two amendments that are folded in below: TB-7's third part
became the exact-contents rule, and the system-supplied libraries are recorded
(§5a). What step 1 landed is listed in §5. A managed Tor that is absent or
fails is announced, never refused (TB-2, Rick, 2026-10-19): the daemon
starts, and what it does is the posture table in
[`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md).
Identifier family `TB-1…TB-n` (index row registered at birth per rule 194
§1). Decision authority: Rick. Rule 126 is cited: this changes a security
boundary (what the Tor pin proves) and a startup contract.

This round amends two ruled documents and restates neither:
[`P2P_2_ENDPOINT_ROUND.md`](P2P_2_ENDPOINT_ROUND.md) PWD-E7 (the daemon's
overlay posture) and
[`ARCHIVAL_BOND_2D2_SP_T0_TOR.md`](ARCHIVAL_BOND_2D2_SP_T0_TOR.md) DQ-T0.5 (the
pin and its packaging). Code anchors below were verified at `dev` `e0fb3eaa8`.

---

## 1. Why this round exists

Tor has become essential to a Shekyl node (Rick, 2026-10-06), and the tree does
not say so. "Essential" is ruled in TB-1 as: a node has Tor unless its operator
has explicitly declined it. PWD-E7 was ruled when Tor was an overlay posture: its seam table
reads "tor control unavailable ⇒ no overlay inbound; the node is outbound-only
on that zone", and the code does exactly that. Installing `v3.1.0-alpha.9` on
the Foundation's hosts showed what that costs once Tor is not optional.

## 2. What was found (each item observed, not inferred)

1. **No published artifact carries tor.** The release job copies four binaries
   into the package (`.github/workflows/gitian.yml:132`) and never mentions tor.
2. **A node with no pinned tor runs clearnet-only and says so at a level nobody
   reads.** The message is `MINFO` (`src/p2p/net_node.inl` line 869 at `81a16fbae4`), hidden at the
   default log level. That is PWD-E7's ruled "calm skip"
   (`rust/shekyl-tor-control-daemon/src/blocking.rs` line 65 at `e0fb3eaa8`;
   the file is since deleted), not a defect in the code.
3. **A staged bundle under a name the resolver does not compose is not found.**
   Internal hosts held the pinned binary — its digest equals the x86_64 pin —
   under `/opt/shekyl/tor-expert-bundle-<version>/tor/`, while the resolver
   composes `/opt/shekyl/<bundle_version>-<bundle_target>/tor`
   (`rust/shekyl-tor-control-client/src/binary.rs:361`). Those daemons ran
   without managed Tor.
4. **The launcher passes its whole environment to tor.** The spawn builds a
   command from the verified path and sets no environment
   (`rust/shekyl-tor-control-client/src/control/actor.rs:890`); no file in the
   three Tor crates clears the environment or sets a variable in it. `LD_PRELOAD`, `LD_LIBRARY_PATH` or
   `DYLD_INSERT_LIBRARIES` from a shell, a unit file or a profile therefore
   loads code into the process whose file was hash-verified.
5. **The Linux `tor` in the Expert Bundle does not use the libraries shipped
   beside it unless told to.** It needs `libevent-2.1.so.7`, `libssl.so.3` and
   `libcrypto.so.3` and carries no `RPATH` or `RUNPATH`. Run with the three
   bundled copies beside it and no `LD_LIBRARY_PATH`, the loader took all three
   from the system directory; with `LD_LIBRARY_PATH` set to the bundle's `tor/`
   directory it took the bundle's. What that meant on the hosts probed on
   2026-10-06, as they were that day and not as a property of any
   distribution: the internal Ubuntu 24.04 hosts would have run tor on their
   own OpenSSL (3.0.13 there) in place of the bundle's (3.5.8 in 15.0.24), and the floor
   device's image (Ubuntu 26.04) had no `libevent-2.1.so.7`, so tor would not
   have started on it. The pin covers the `tor` file only.
6. **The macOS `tor` names its one library by `@executable_path`**
   (`libevent-2.1.7.dylib`, read from the binary's strings; not run). The
   Windows bundle ships `tor.exe` with no library beside it.
7. **The pin is behind, and three published targets have none.** See §4.
8. **This build of tor is GPL.** `tor --version` prints that it is covered by
   the GNU General Public License.
9. **FreeBSD has no Expert Bundle.** The Tor Project publishes Windows, macOS
   and Linux; Shekyl publishes a FreeBSD build.
10. **Pointing the Linux loader at a directory makes every library in that
    directory a candidate, not just the three the bundle ships.** `tor` also
    needs `libz.so.1`, which the bundle does not carry. With a `libz.so.1`
    placed in the bundle directory and `LD_LIBRARY_PATH` set to it under a
    cleared environment, the loader took that copy. So the fix for finding 5
    opens this, and a pin over four named files does not close it.
11. **Windows searches the executable's own directory before the system's.**
    `tor.exe` imports only operating-system libraries (`ADVAPI32`, `CRYPT32`,
    `IPHLPAPI`, `KERNEL32`, `SHELL32`, `SHLWAPI`, `USER32`, `WS2_32` and the
    universal C runtime's `api-ms-win-crt-*`), read from its import table. That
    does not help: a library of one of those names placed beside `tor.exe` is
    found first unless Windows treats it as a known system library, and the
    portable zip unpacks into a directory the user can write. This is search
    order, not an environment variable. Windows also treats `VERSION.DLL` and
    `version.dll` as one name, so any rule that matches on a file's name has to
    do the same.
12. **glibc searches subdirectories of a library-path entry before the entry
    itself.** With `libz.so.1` placed only in
    `<tor dir>/glibc-hwcaps/x86-64-v2/` and the loader pointed at the tor
    directory under a cleared environment, that copy was loaded (glibc 2.41).
    A listing of the tor directory's top level shows a `glibc-hwcaps` entry
    and no library. A rule that looks for library files at the top level
    passes this.
13. **OpenSSL inside the managed tor reads a configuration file from a path
    any local account can create.** Every Expert Bundle checked (2026-10-16:
    `linux-x86_64`, both macOS targets and `windows-x86_64` at 15.0.24 and
    15.0.25, and `linux-aarch64` 16.0a13) compiles in `OPENSSLDIR`
    `/var/tmp/dist/openssl/ssl`, with its modules and engines directories
    beside it. On Unix `/var/tmp` is world-writable and `dist` does not
    exist; on Windows the same string is a drive-relative path, under the
    current drive's root, and `OSSL_WINCTX` is undefined, so no registry
    setting replaces it. Tor initialises OpenSSL without
    `OPENSSL_INIT_NO_LOAD_CONFIG` (`crypto_openssl_mgt.c`, identical at
    `tor-0.4.9.13` and `tor-0.4.9.14`), so OpenSSL reads `openssl.cnf` there
    whenever `OPENSSL_CONF` is unset. A configuration can name a provider or
    engine module by absolute path, and OpenSSL loads it into tor. Given a
    configuration that names a missing provider module, with diagnostics on,
    tor aborts at start (`subsysmgr.c:147`) on every target run, while a
    merely malformed file is ignored: Linux x86 (15.0.24), Linux aarch64 on
    the floor device (16.0a13), macOS aarch64 (15.0.24 and 15.0.25) and
    Windows (both builds, `0xC0000409`). macOS x86_64 was not run. The macOS
    arms ran on an ad-hoc-signed copy of the pinned files: as shipped, the
    aarch64 `tor` and its `libevent` carry no code signature, and Apple
    Silicon kills them at exec (TB-11's launch test). On Windows `C:\`
    lets any authenticated user create a directory, and a new `C:\var`
    inherits Modify for all of them, so any local user can write
    `C:\var\tmp\dist\openssl\ssl\openssl.cnf`; with `OPENSSL_CONF` unset, a
    file placed at that default in a sandbox did not load, for a reason not
    yet traced, so the default stays a live risk. Nothing was planted at a
    real path. TB-7 part 2 closes it by naming the launcher's blank file in
    `OPENSSL_CONF`. The bundles also compile in `MODULESDIR` and `ENGINESDIR`
    under the same root; the launch reaches neither (no configuration names
    a module, no provider is loaded by name, `HardwareAccel` is off).
    **Reopen** when a typed option adds hardware acceleration or a named
    provider: the launch then names an absolute directory it owns
    (`AccelDir`, `OPENSSL_MODULES`).

## 3. The rulings

Every row was ratified by Rick on 2026-10-06. The last column records anything
said about a row on its own.

| Row | Proposal | Ruled |
| --- | --- | --- |
| **TB-1** | **A node has Tor unless its operator explicitly declines it.** The default ephemeral posture is not an optional overlay that is quietly absent: it is present, or it was declined in configuration. Clearnet-only is a **supported, explicit operator choice**, made with `tor = off` and `clearnet = on`, and a node running that way says so at warning level on every boot. It is never a default and never automatic ([`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md) posture table, `TSR-Q11`). In some countries using Tor carries more risk than clearnet; the node makes the choice easy and states its consequence plainly: the node's transactions go out over clearnet without Tor's address hiding. Who it is for: an operator who wants to take part and is not relying on network-level privacy for the node (an exchange, the Foundation's own infrastructure); a node whose Tor is failing; a place where Tor is watched or blocked. What it costs, stated: that node's address is visible to its peers, as on any clearnet node, and its own transactions get Dandelion++ over clearnet and no onion route. Every clearnet link carries the Noise layer, and the consequence the node states for `tor = off` is that peers can see its address. It is a choice about one node's transport; no wallet guarantee and no consensus rule depends on it. PWD-E7 stands unchanged, including its seam row "tor control unavailable", which applies from the first boot, and its two postures, its lack of a verifier, its lack of a persisted key, and the forbidden direction | **Rick, 2026-10-06**: reading (a) of two put to him — clearnet-only is supported and explicit. On the plaintext cost: "the cost it describes ends at the Noise flip, which will occur shortly now that we have alpha.9 in testnet". **Rick, 2026-10-19**: never a default; the node states the consequence. **Rick, 2026-10-20**: no automatic fallback; only the operator's own act |
| **TB-2** | **A managed Tor that is absent or fails is announced, never refused.** Every release bundle carries the pinned Tor, so a managed Tor is missing only if someone deleted it, or it fails. The install defects are: not found, a digest mismatch on any pinned file, anything in tor's directory that is not pinned (TB-7), not a file, not executable, or unreadable. The daemon starts. A pin failure does not execute that binary. What the node does, and which `ManagedTorFix` values the message offers, is the posture table ([`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md), `TSR-Q10`, `TSR-Q11`). A failed start is a Process cause there, not an install defect | Rick, 2026-10-06; this form, 2026-10-19 and 2026-10-20. The behavior is stated once, in the posture table |
| **TB-3** | **A runtime failure is the supervisor's** ([`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md)). A verified tor whose bootstrap fails, that dies, or whose start fails after a good pin, is retried with capped backoff and never given up. What the node does meanwhile is the posture table (`TSR-Q11`). TB-2 is the install and the absent bundle; TB-3 is the process and the network | Rick, 2026-10-06; amended by `TSR` at its ratification, 2026-10-15; `TSR-Q11`, 2026-10-20 |
| **TB-4** | **A target's Tor disposition is a type with no third state.** `Pinned(pin)` or `Unavailable { reason }`; a build target with neither does not compile. Today `CURRENT_PIN: Option<TorPin> = None` cannot tell "not pinned yet" from "ruled unavailable". An `Unavailable` target starts as TB-2 says, and its message names the platform's remedy. `Unavailable` is a gap to close for every host the release builds, not a resting state of a shipped OS: every such OS ships its Tor. A host taken out of that matrix stays `Unavailable` and carries `switched_off` with the ruling that took it out (riscv64 Linux, CA-1, 2026-10-24): the row is kept so a source build compiles, it is not a gap, and it is not a third disposition | Rick, 2026-10-06; "a gap to close", Rick, 2026-10-19; release-matrix amendment, Rick, 2026-10-24. **Amended by TB-14 (Rick, 2026-12-24):** a third disposition, `System`, for a target whose operating system packages tor and for which no Expert Bundle exists. FreeBSD moves to it; it is not a gap |
| **TB-5** | **FreeBSD is `Unavailable` until it ships its Tor; meanwhile the operator installs tor and attaches it.** `pkg install tor`, then `tor = operator` for outbound and an operator-provisioned onion service for inbound (PWD-E7's second posture, with its durable-address warning). Shekyl ships a user guide for it. Carrying a tor in the FreeBSD artifact closes the gap (TB-4) | **Rick, 2026-10-06**: "users there will have to install their own"; a guide at least, incorporation into our package to be looked at. Rick, 2026-10-19: the `Unavailable` row is a gap to close. **Superseded by TB-14 (Rick, 2026-12-24):** the operator still installs tor, and Shekyl manages it. `tor = operator` stays the operator's own choice on every platform |
| **TB-6** | **Every artifact that carries `shekyld` carries the pinned bundle, and the bundle's tarball is checked before it is opened.** The property: the Expert Bundle tarball enters the build as a pinned input, its digest is compared with TB-9's file before anything is extracted from it, and a difference fails the build, whatever does the fetching. It is not a download in the packaging step, so the archives, the zip and the installer carry it as well as the `.deb` and `.rpm`, and the build is offline and reproducible from that point. The mechanism is the implementing change's to choose: a gitian `files:` entry records an input's hash and does not refuse a wrong one, whereas the depends system both fetches and checks (`$(package)_sha256_hash`). Placement: a directory of its own beside the executable in archives (TB-7 is why it cannot share one), under `/opt/shekyl/<bundle_version>-<bundle_target>/` in system packages, never in `/usr/local/bin`, where it would shadow a distribution's tor. Only `tor` and the libraries it loads are shipped — the pluggable transports are 30 MiB Shekyl does not use | Rick, 2026-10-06 |
| **TB-7** | **The pin covers every file in tor's directory, the directory holds nothing else, and the launcher lets nothing else in.** Three parts. (1) Each pinned file has its own digest through the same canonicalize-then-hash gate: on Linux `tor`, `libevent-2.1.so.7`, `libssl.so.3`, `libcrypto.so.3`; on macOS `tor` and `libevent-2.1.7.dylib`; on Windows `tor.exe`. On macOS the files that ship are Shekyl's Developer ID-signed copies, so a macOS row pins two sets: `files`, the signed bytes the daemon checks, and `upstream`, Tor's as extracted; `tor_bundle.py` ties them (TB-11). (2) The launcher clears the environment and then sets a closed set, each value from a trusted source and none from the parent's environment: `OPENSSL_CONF` on every platform, to the launcher's blank file in the data directory; on Linux the library path, to the verified binary's own directory; on Windows `SystemRoot`, from the OS (`GetSystemWindowsDirectoryW`). Every Expert Bundle's OpenSSL compiles in `OPENSSLDIR` `/var/tmp/dist/openssl/ssl` and tor does not opt out of OpenSSL's configuration loading, so without `OPENSSL_CONF` a file any local account can create there could make OpenSSL load a module into tor (§2 finding 13). (3) **The tor directory contains exactly the pinned files and nothing else**: no other entry, no subdirectory, names compared without regard to case on Windows. It is an allowlist, not a scan for library-looking names, because the loader does not confine itself to names a scan would think of or to the top level — §2 findings 10 to 12. It is also why the bundle needs a directory of its own. Three negative tests, each of which must refuse: a planted file at the top level, a planted `glibc-hwcaps/<level>/libz.so.1`, and a planted `VERSION.DLL` | Rick, 2026-10-06 (part 3 in this form is his amendment at ratification; part 2's Windows variable, 2026-10-15, from the TSR-Q7 Windows run, landed in #1083; part 2 amended 2026-10-16 from "at most one variable" to the closed set, adding `OPENSSL_CONF`) |
| **TB-8** | **The `PATH` tier is deleted for a `Pinned` target.** A `tor` found on `PATH` has its libraries elsewhere and cannot pass a four-file pin, and `PATH` is the widest check-to-exec window the resolver has. The override, beside-the-executable and `/opt/shekyl` tiers remain | Rick, 2026-10-06. A `System` target (TB-14) has no `PATH` tier either: its candidate is the one path its row names |
| **TB-9** | **The pins are one data file.** `build.rs` reads it and emits constants: the pin stays compiled in and is never read at runtime. The file is the only source for what the packaging side needs — tarball digest, per-file digests, bundle and tor versions, target label, the `Unavailable` dispositions — and the build recipe and the packaging check read it, they do not copy it. Two gates: the packaging job hashes the files it is about to pack against the file and fails on a difference (a test edits a digest and sees the build fail), and the file's set of targets equals the set of compiled arms | Rick, 2026-10-06 |
| **TB-10** | **Re-pin to tor 0.4.9.14** with the digests in §4: the stable Expert Bundle 15.0.25, and on `linux-aarch64` the alpha line's 16.0a14, under DQ-T0.5's existing ruling and reopen criterion | Rick, 2026-10-06; re-pinned from 15.0.24 to 15.0.25 on the stable targets, Rick, 2026-10-16; `linux-aarch64` from 16.0a13 to 16.0a14, Rick, 2026-10-17 |
| **TB-11** | **Windows and macOS become `Pinned` only with a launch test each.** Their digests are verified (§4); what is missing is evidence that the pinned binary starts under Shekyl's launcher on those platforms. The Windows test also asserts that `tor.exe`'s import table names only operating-system libraries, so that a future bundle which starts shipping its own DLL is noticed. The macOS test establishes what the signature on the pinned binary is and whether it carries the hardened runtime; inside a macOS `.app` the tor binary falls under Shekyl's code signing and notarization. What it established (measured on the macOS build host, 2026-10-22): Tor's macOS `tor` and `libevent` ship unsigned, and an unsigned arm64 binary is killed at exec, so Shekyl signs both with its Developer ID, hardened runtime on. The signed `tor` refuses a `libevent` signed by another team, so the pair is signed together. `codesign --remove-signature` does not give Tor's bytes back (it leaves `__LINKEDIT`'s vmsize grown), so the tie between the two digest sets is structural: `tor_bundle.py` rebuilds the signed file from Tor's with exactly the edits signing makes and requires it to equal the shipped file, so every byte outside the signature is Tor's | Rick, 2026-10-06. **Windows half satisfied 2026-10-17**: the `tor-pin-verify` Windows entry, [run 39006957604](https://github.com/Shekyl-Foundation/shekyl-core/actions/runs/39006957604). **macOS satisfied 2026-10-23**: pinned at 15.0.26 (Rick, 2026-10-23: the signed pair is a release asset on this repository); `tor-pin-verify`'s two macOS entries, run against the signed bytes, [run 40062679948](https://github.com/Shekyl-Foundation/shekyl-core/actions/runs/40062679948), green on all five entries. Gatekeeper (measured 2026-10-23): a signed, unnotarized `tor` carrying a browser's quarantine flag is blocked even when a non-GUI parent launches it (the assessment waits on a prompt and the process never starts); without the flag it runs. Notarization is Rick's decision. The hardened runtime also kills `tor` when it runs HashX's compiled proof-of-work hash, a page written then made executable without `MAP_JIT` (measured 2026-11-08, `TOR_SUPERVISOR.md` `TSR-F18`); the launch passes `CompiledProofOfWorkHash 0` on macOS rather than adding an entitlement that would allow unsigned executable memory |
| **TB-12** | **"Every published target" includes the GUI wallet's installers.** That set is `shekyl-core`'s own artifacts **and** `shekyl-gui-wallet`'s (`.deb`, AppImage, Windows setup, macOS `.dmg`), which carry `shekyld` as a sidecar built from the core tag and therefore inherit its pin and need the bundle beside it. That work is in another repository and is tracked there; until it lands the GUI's daemon follows TB-2 (the posture table) | Rick, 2026-10-06; amended with TB-2, 2026-10-19 |
| **TB-13** | **Licences travel with the binary.** Every artifact that carries tor carries the bundle's licence texts and the location and signature of the source of the tor version its pin names. Whether a pointer to the signed upstream source meets the GPL's source obligation is to be confirmed before beta, not assumed | Rick, 2026-10-06 |
| **TB-14** | **FreeBSD runs the tor its operator installs from FreeBSD's packages, as a managed Tor.** The operator runs `pkg install tor`; Shekyl's supervisor launches that binary exactly as it launches a pinned one, with the cleared environment, the blank configuration files, the owning control connection, a new onion each boot (or the operator's key, `TSR-Q15`), respawn, guard pinning and the Status reporting. Only the pin is given up, so a FreeBSD node keeps the same privacy posture as every other platform's. The tor's security updates are FreeBSD's ports team's (`security/tor`), and its OpenSSL is FreeBSD's base system's, so Shekyl does not maintain a tor, an OpenSSL or a libevent for FreeBSD. **Built (with the Tor lane's corrections of 2026-12-24):** (1) A third disposition, `System { path, floor, install, upgrade }`, in `config/tor_pins.json`, `build.rs`'s generated `TorDisposition`, `tor_pins.py` (the pin-file reader `tor_bundle.py` loads; the packager fetches, stages and verifies nothing for a system row) and `check_tor_pin_targets.py` (which prints it on every run); `build.rs` and `tor_pins.py` admit a system row on FreeBSD alone, the one target whose access lists the check reads. Its witness is `VerifiedSystemTor`, the path and the version its check read; `VerifiedTorBinary` stays the pin's alone, and a launch takes a `TorBinary`, one or the other. (2) What replaces the pin: the path is the row's, `/usr/local/bin/tor`; `tor-file` may name another and is held to the same check. The file, its links resolved, is a regular executable file owned by root, not writable by its group or others, and carrying no access-list entry beyond its mode, and so is every directory above it. The access list is read because the mode alone is not who may write: on FreeBSD's ZFS (NFSv4 lists) or an ACL-mounted UFS (POSIX.1e) one entry can let another account write a file whose mode passes, so any non-trivial list is refused and named (`shekyl_os_account::has_extended_access_list`; Rick's review of #2056, 2026-12-25). No library path is set: FreeBSD's loader takes tor's libraries from the root-written hints (`/lib`, `/usr/lib`, `/usr/local/lib`), and the launch's environment is the blank OpenSSL configuration alone. (3) A floor of version and module, read from `tor --version` and `tor --list-modules`, which tor answers before it reads any configuration; each runs with a cleared environment, bounded at 5 s and 4 KiB of output. The version is at least the row's floor, 0.4.9.2, derived in §5b from what the launch and the control client send. It is never the pinned version, so a re-pin on the other targets does not lock FreeBSD out. Proof of work on onions is a module chosen when tor is built, and a port can be built without it, so `--list-modules` must report `pow: yes`; a tor without it is refused, as one below the floor is. (4) The checks run at every launch, each respawn included (the supervisor's pin check, TSR-F6), because `pkg upgrade tor` replaces the binary under a running daemon and the next respawn runs the new one. After the launch the supervisor reads the running tor's version over the owning connection (`GETINFO version`) and requires it to equal, byte for byte, what the check read; a difference kills the child. That guards against a `pkg upgrade tor` between the check and the exec. It does not guard against root replacing the file with one that reports the same version: what root installs is trusted, as the package is. A tor that is absent is the `missing` cause and one that fails the check is `install-defect`; both follow TB-2: announced, the daemon starts, and the log line says what failed, naming `pkg install tor` when the tor is absent and `pkg upgrade tor` when it is below the floor or lacks the module. The node offers the fix `system-package`, "Install or upgrade this system's Tor package, or name a Tor that passes its check.", in place of `restore-managed` (Rick, 2026-12-24; RPC 4.25). Neither the floor nor the consensus's recommendation promises security fixes. A tor between the floor and the versions the directory authorities recommend runs. When the consensus stops recommending it, Tor's `DANGEROUS_VERSION` status is the `flagged` fact, not a cause (IG-Q70, kept by Rick's ruling of 2026-12-24): "The Tor network no longer recommends this Tor version." The node adds the remedy as a fix: `system-package` on a `System` target, and `upgrade-shekyl`, "Upgrade Shekyl when a release updates the bundled Tor.", on a pinned one. (5) A launch test on the FreeBSD host, as TB-11 requires of Windows and macOS: `freebsd_runs_the_systems_tor` checks the installed tor, and the supervisor's lifecycle tests run against it: respawn after a kill, the guard pin, and a new onion each boot. A bootstrap alone is not enough: the managed child's exit observer and its kill-on-drop depend on the platform and had not run on FreeBSD. It runs at the floor version as well as the newest. TB-6's bundle and TB-13's licences do not apply: a `System` artifact carries no tor. The wallet stack and the staking service take their Tor through the same resolver, so the disposition covers them | **Rick, 2026-12-24**: "we will take the middle way", over building tor and its libraries from source (§3) and over leaving the operator to attach their own (TB-5). Measured on the FreeBSD host the same day (15.1, packages unpacked into a home directory, nothing installed): the quarterly repository carries tor 0.4.9.13, `latest` carries 0.4.9.18; both list the `pow` module and link `libssl.so.35` and `libcrypto.so.35` from the base system and `libevent-2.1.so.7` from the package; started with the launch's options and a blank torrc, 0.4.9.18 bootstrapped to 100% in seconds and created an onion with proof-of-work defenses on |

### Refused in this round

| Name | Status | Why, and what reopens it |
| --- | --- | --- |
| `--tor-pin-override <sha256>` | **REJECTED** | It is flexibility provisioned ahead of need, and it turns a structural gate into one a unit-file edit opens. **Reopen** if a Tor security advisory cannot be answered by a Shekyl release in time |
| A signed pin manifest that moves between releases | **REJECTED** | It is an update channel: one key becomes "run this binary on every node", and a startup fetch is a beacon. A Tor CVE costs a patch release, as a CVE in any shipped dependency does. **Reopen** on the same criterion as above |
| Depending on a distribution's `tor` | **REJECTED where an Expert Bundle exists**; ruled for FreeBSD by TB-14 (Rick, 2026-12-24) | A distribution build cannot match the pin; "our tor, their OpenSSL" is the same objection one layer down (finding 5). On FreeBSD there is no pin to break: no Expert Bundle exists, and tor and its OpenSSL both come from the operating system, its packages and its base system, kept current by FreeBSD's security process. What a `System` target gives up is the pin itself, and TB-14 says what checks the binary in its place |
| Building tor from the signed source inside gitian | not this round | The route to a stable `linux-aarch64`. A round of its own. For FreeBSD it was set aside on 2026-12-24 (TB-14): it would make Shekyl FreeBSD's maintainer of tor, OpenSSL and libevent security updates. riscv64 Linux left the release matrix on 2026-10-24 (`switched_off`: CA-1) and is not a gap this round closes |

## 4. The pins TB-10 and TB-11 adopt

Every tarball carries a valid signature (`VALIDSIG`, not only `GOODSIG`) from
the Tor Browser Developers key `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`
(signing subkey `022DA248432D2A0E0F54E65E316C1FACD62D07D9`), the key
`binary.rs`'s `TOR_SIGNING_KEY_FPR` names. The bundles below were
downloaded from the Tor Project's archive on 2026-12-14 and ship tor
`0.4.9.18`.

| Target | Bundle | Tarball SHA-256 |
| --- | --- | --- |
| `linux-x86_64` | 16.0.4 (stable) | `a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7` |
| `linux-aarch64` | 16.0.4 (stable) | `e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98` |
| `windows-x86_64` | 16.0.4 (stable) | `a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9` |
| `macos-aarch64` | 16.0.4 (stable) | `cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8` |
| `macos-x86_64` | 16.0.4 (stable) | `ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0` |

From 16.0.1 the `macos-aarch64` `tor` and `libevent` arrive carrying the
linker's ad-hoc signature (`adhoc,linker-signed`); the `macos-x86_64` files
are unsigned, as every macOS file was through 15.0.26.

Extracted files, by target:

| Target | File | SHA-256 |
| --- | --- | --- |
| `linux-x86_64` | `tor` | `b552fc01a8d81f131b5f73cf3bbc88531fccc0af733ff5f18f309db7f688b742` |
| | `libevent-2.1.so.7` | `d252ad9c63de5ac276bdcf73f466ecf6ce0b390f33c3d241b6a32ea4e2f59ef6` |
| | `libssl.so.3` | `174da9f11040f8458da324dd9f12bd5580ac74106300b3fb37ac40ac429c3bcb` |
| | `libcrypto.so.3` | `5aeabfdc44a25644ba8aa1fca1195eb8d1ee5620dd997071de96e1e7c8e60323` |
| `linux-aarch64` | `tor` | `1b7adac3be2d6427afe1b7fdbb52601495ebf6e13383c73921ed9d878c94c139` |
| | `libevent-2.1.so.7` | `097958f586ffce01273a57557e17062357d92343724e1f112ea61ad8261ce577` |
| | `libssl.so.3` | `fa774fca7fbc066015a34844dfd81229653b6a1005c2ca5164025dccd460bc89` |
| | `libcrypto.so.3` | `fcd2e9e3b000c49599b9b4d6aa8a560ca6850b97facbefe7292a93614f6db40d` |
| `windows-x86_64` | `tor.exe` | `67a4e82af0ff88e04d0cda06d185ce9f140001f182d485295f6e0442925abf43` |
| `macos-aarch64` | `tor` | `980c40538b7fcb3f1ae7e491d018044f477226763f95a43476e947097259dc4b` |
| | `libevent-2.1.7.dylib` | `d51339ae695865b911c56c6d4da9a4084a74c9484c856c4fa5c22440ba82e0b9` |
| `macos-x86_64` | `tor` | `6feecbe49c5c5f1af57995a56dfa3c2981f0c9e5006b59f92b42ac475ec7fdaf` |
| | `libevent-2.1.7.dylib` | `25646a77c3f71f62f7cc3756320e6f7c3cc48174d5763b11ba03148daaae81e9` |

The macOS files above are the rows' `upstream`. What ships is Shekyl's
Developer ID-signed copy of each (TB-7 part 1, TB-11), signed once on
2026-12-15, hardened runtime on, and published in the
`tor-macos-16.0.4-signed` release on this repository. These are the rows'
`files`, the digests the daemon checks at launch:

| Target | File | Signed SHA-256 |
| --- | --- | --- |
| `macos-aarch64` | `tor` | `67fa5f82dd3135c71412eafbb6a21757f08298e5de79994f8b87163879eb8733` |
| | `libevent-2.1.7.dylib` | `a5c20cace76c1e808ac50257216cfe0781263a9240b5371e3c1a28ff466dbc73` |
| `macos-x86_64` | `tor` | `b9b12f9518c1f303aafd54adf7fd6ddb3675253380ba2f63fd073e0b788908f7` |
| | `libevent-2.1.7.dylib` | `84da96543892113c948bf29b536967887d6c02cc0c6a8d6b32810664d950cba7` |

Every pinned bundle carries OpenSSL **3.5.10** (1 Dec 2026), read on
2026-12-14 at 16.0.4 from the version string in the staged files: `libcrypto.so.3` in
both Linux bundles, and the statically linked copy in `tor.exe` and in both
macOS `tor` binaries. 16.0.1 carried 3.5.9, and the 15.0.24 `tor.exe` 3.5.8.

The Windows bundle's `tor/` also holds `tor-gencert.exe`, a directory
authority's tool that Shekyl does not ship. `tor.exe` links OpenSSL, libevent
and zlib statically, so its licence texts include `docs/zlib.txt`. Its import
table names 21 DLLs and its delay-load table names none: `ADVAPI32.dll`,
`CRYPT32.dll`, `IPHLPAPI.DLL`, `KERNEL32.dll`, `SHELL32.dll`, `SHLWAPI.dll`,
`USER32.dll`, `WS2_32.dll` and thirteen universal C runtime API sets
(`api-ms-win-crt-{conio,convert,environment,filesystem,heap,locale,math,private,runtime,stdio,string,time,utility}-l1-1-0.dll`).
That list is the Windows row's `imports`; it is the same set the 15.0.24
`tor.exe` imports.

These rows are the pin of record: they are the `linux`, `windows` and `macos`
rows of `config/tor_pins.json`, which `build.rs` compiles and the packaging
tool reads, recorded through `RELEASE_CHECKLIST.md`'s "Bundled Tor pin
current" procedure.

## 5. Order of work

1. **Linux, both architectures, every artifact type:** TB-6 to TB-10 and TB-13,
   with TB-4's type and TB-1's every-boot warning for a declined Tor. Validated by the crate's tests, the `tor-pin-verify`
   workflow at the new bundle version, and a gitian dry run. **LANDED.** Where
   each row lives:
   - TB-4, TB-9: `config/tor_pins.json` is the one data file.
     `rust/shekyl-tor-control-client/build.rs` compiles the build target's row
     into `binary::CURRENT_DISPOSITION` (`TorDisposition::Pinned` or
     `Unavailable`) and fails the build for a target with no row.
     `scripts/ci/check_tor_pin_targets.py` holds the file's hosts equal to the
     gitian descriptors' hosts. "The set of compiled arms" is read as that:
     with the row compiled by `build.rs` there are no hand-written `cfg` arms
     left to compare, so the gate compares against what the release builds.
   - TB-6: `scripts/release/tor_bundle.py` checks the tarball's digest before
     opening it and stages only the pinned files. The Linux gitian descriptor
     stages into `tor/` beside the binaries, with `tor-licenses/` beside that;
     the package job installs the same files under
     `/opt/shekyl/<bundle_version>-<bundle_target>/`. The descriptor stages
     with `--no-fetch`: the tarball comes from the sources cache that
     `gitian-build.py` filled before the build, and a cache miss stops the
     build instead of downloading inside it.
   - TB-7: `binary::verify_candidate` (exact contents, per-file digests, one
     canonical directory carried by the witness) and
     `control::launch::managed_tor_command` (cleared environment, then the
     closed set of `control::launch::LaunchEnvironment`: `OPENSSL_CONF` naming
     the launcher's blank file everywhere, the loader path from the witness
     on Linux, `SystemRoot` on Windows). The cleared environment applies on
     every platform. `openssl_reads_only_the_launchers_configuration` proves
     the pinned tor's OpenSSL reads the file `OPENSSL_CONF` names, and that
     the launch starts with the blank file there. A Windows `tor.exe` does not start without `SystemRoot`: the
     0.4.9.13 build aborts within about 0.1 s with `0xC0000409`, "subsystem
     crypto (at 7) initialization failed", and restoring that one variable
     is enough (observed on Windows, 2026-10-15; the launcher change is
     #1083). The launcher sets it
     from `GetSystemWindowsDirectoryW`, never from the parent's environment.
     A failed call is `ControlError::SystemDirectory` and carries the OS
     code, not a path. `the_managed_launch_environment_is_exact` lists the
     variables the command sets; it cannot see `env_clear`. The proof is
     `managed_tor_child_inherits_no_environment`, which re-executes with a
     poisoned `SystemRoot` on Windows and reads the environment the child
     received. The Windows job in `build.yml` runs both, and clippy for
     this crate.
     The launcher also names every file tor would otherwise find by itself:
     `--torrc-file`, `--defaults-torrc`, `--GeoIPFile` and `--GeoIPv6File`
     all name one zero-length file, `blank`, which it writes in the
     `DataDirectory`. The directory is owner-only, and the write does not
     follow a symlink or a hard link. Without them tor reads its compiled-in
     defaults, and the pinned Linux bundle's are under `/var/tmp/dist/tor/`
     (`etc/tor/torrc`, `etc/tor/torrc-defaults`,
     `share/tor/geoip`, `share/tor/geoip6`), a path any local account can
     create; command-line options override only the keys they name. On
     Windows the torrc is under the user's `APPDATA`, found through the shell
     API, which the cleared environment does not move. The live test is
     `managed_tor_reads_no_configuration_but_its_own`: tor's own log must name
     no configuration or GeoIP file but that one.
     Where the launcher sets the loader path, a directory whose own path
     holds `:`, `;` or `$` is refused: the loader reads that variable as a
     list and would search other directories than the one checked.
   - TB-8: `binary::candidate_from` takes no `PATH`.
   - TB-10: the two Linux rows of §4.
   - TB-13: `tor-licenses/` in each archive and `/usr/share/doc/shekyl/tor/`
     in each package: the bundle's licence texts and a `SOURCE.txt` naming
     the bundle, its digest and signing key, and the `tor` source and its
     signature.
   - TB-1: `tor = off` logs the clearnet-only warning on every boot. A node
     with no tor found, which has not declined, warns too (it was an info
     line); TB-2 says what it then does and says.
   - FreeBSD is an `Unavailable` row with its reason, a ruling. riscv64
     Linux left the release matrix on 2026-10-24: its row stays
     `Unavailable`, so a source build still compiles, and carries
     `"switched_off": "CA-1"`, the record of that ruling
     (`CRYPTO_AUDIT.md` §1). The marker is a closed shape, the same rule
     in `build.rs` and `tor_bundle.py`: `unavailable`, not `pending`, and
     a work-item id. A pinned row, or a row that is also pending, is
     refused. `check_tor_pin_targets.py` holds that no gitian descriptor
     builds a switched-off row, that every other row is built by one, and
     prints switched-off rows on every run. A row may carry `"pending"`,
     the work item that will pin it; it compiles as `Unavailable`, so
     TB-4's two states stand at runtime, and
     `check_tor_pin_targets.py` prints every pending row. A pending row
     is a gap. A switched-off row is not. None is pending now: the macOS
     rows were, until TB-11 pinned them.
2. **Windows and macOS:** TB-11, a pin and a launch test for each; and the
   GUI wallet's installers (TB-12), in `shekyl-gui-wallet`. **The Windows
   and macOS halves are LANDED**; the GUI wallet's installers are not. The
   macOS half:
   - The pin: both `macos` rows at 16.0.4, each with two digest sets, `files`
     (the Developer ID-signed bytes the daemon checks) and `upstream` (Tor's).
     `build.rs` and `load_pins` refuse a macOS row without `upstream` and any
     other row with it.
   - The signed pair: signed once per re-pin on the signing host and
     published as the `tor-macos-<version>-signed` release on this repository
     (`signed_url`; Rick, 2026-10-23). The digest in the row is the
     integrity check, not the hosting.
   - The tie: `scripts/release/tor_macho.py` proves every byte outside each
     signature is Tor's (`check_signature_tie`). `tor_bundle.py` runs that
     check at pin time (`tie`), when it stages, and when it verifies.
   - The package: `tor_bundle.py fetch` (which `gitian-build.py` runs) puts
     the tarball and the signed files in one sources cache. `stage` reads
     that cache and no other directory. The macOS gitian descriptor stages
     into `tor/` with `tor-licenses/` and verifies, tie included.
   - The launch test: `tor-pin-verify`'s two macOS entries run the live tests
     on the exact signed bytes, against the compiled pin.

   The Windows half:
   - The pin: the `windows` row of `config/tor_pins.json`, `tor.exe` only,
     with `imports`, the DLLs it may import (§4). `build.rs` and
     `tor_bundle.py`'s `load_pins` both refuse a Windows row without the list
     and any other row with one.
   - The import check: `tor_bundle.py` reads `tor.exe`'s PE import table when
     it stages and when it verifies, and refuses a DLL the list does not name,
     any import its delay-load table records, and a data directory that sets
     only one of its address and size. A future bundle that starts shipping or
     loading its own DLL is refused at packaging, not noticed in the field.
     It is a tripwire on the Tor Project's digest-pinned builds, not a proof
     about any binary: a delay-load helper finds its descriptors through the
     binary's own code, so a binary built to hide one would not show it.
   - The package: the Windows gitian descriptor stages the bundle into `tor/`
     beside the binaries, with `tor-licenses/`, and verifies it, as the Linux
     one does.
   - The launch test: `tor-pin-verify`'s `windows-x86_64` entry fetches the
     bundle, checks its signature, stages it, and runs the launcher crate's,
     the daemon facade's and the wallet's live tests against it ([run
     39006957604](https://github.com/Shekyl-Foundation/shekyl-core/actions/runs/39006957604), 2026-10-17: 8 launcher, 1 wallet and 2 daemon
     tests passed on `windows-latest`).
   - A Windows daemon with no bundle beside it follows TB-2: the daemon
     starts, the missing binary is not executed, and the node behaves as
     the posture table.
3. **FreeBSD:** TB-14's `System` disposition, its launch test on the
   FreeBSD host, and the install guide's `pkg install tor` step. Built:
   the row in `config/tor_pins.json` is `system`, the binary checks the
   packaged tor before every launch (TB-14 (2)–(4)), and the floor is §5b's.
4. **Close the `Unavailable` gaps** (TB-4, Rick 2026-10-19): every host
   the release builds ships its Tor, or runs the system's under TB-14.
   FreeBSD's gap closes with step 3. riscv64 Linux left
   the release matrix on 2026-10-24 (`switched_off`: CA-1) and is not a
   gap this step closes. `check_tor_pin_targets.py` prints every pending
   row, every switched-off row and every system row on every run.

The Foundation's own hosts are reconfigured one at a time after step 1, to the
canonical location, watching the network recover from each dropped node.

## 5a. What stays system-supplied, on purpose

The pin cannot cover a file Shekyl has no source for. With the loader pointed
at the bundle, the Linux `tor` still takes these from the system (observed on
`linux-x86_64`; the `linux-aarch64` `tor` names the same set — `readelf -d`
lists `libz.so.1` as `NEEDED` in both, so neither links zlib statically; so
again at 16.0.4. The `linux-aarch64` bundle carries a `docs/zlib.txt` that the
`linux-x86_64` bundle does not; that is a licence text for a library the
bundle does not ship, and Shekyl does not stage it):

- the glibc family — the dynamic loader, `libc`, `libm`, `libdl`,
  `libpthread` — and `libgcc_s`;
- **`libz.so.1`.**

zlib decompresses data that arrives from the network, so this is "our tor,
their zlib": the objection finding 5 raises about OpenSSL, at a smaller size.
It is accepted because the Expert Bundle ships no zlib and Shekyl does not build
tor; a planted copy is refused by TB-7 part 3, but the system's own copy is
whatever the distribution maintains. **Reopen** with the round that builds tor
from the signed source, which is the only place a pinned zlib can come from.

A missing system library fails a launch the same way the missing `libevent`
would have (finding 5). The floor device's image carries `libz.so.1` (probed
2026-10-06); the launch run on it confirms the whole set rather than taking
that probe as the answer.

### Outside the threat model, stated once

- **`/etc/ld.so.preload` on Linux.** It is root's file. An attacker who can
  write it can replace `shekyld`; the pin was never a defence against root.
- **macOS `DYLD_*` variables.** TB-7 part 2 clears them from the child's
  environment, and the library is named by `@executable_path`, which no search
  path overrides. Tor's macOS binaries carry no identity (x86_64 unsigned;
  arm64, from 16.0.1, the linker's ad-hoc signature, which Shekyl's replaces
  and the tie accepts as exactly that); Shekyl's Developer ID signature turns
  on the hardened runtime, which ignores `DYLD_*` variables,
  and library validation, which refuses a `libevent` signed by another team
  (TB-11). These are a second layer, not the one relied on.
- **A local attacker who can write tor's directory between the check and the
  exec.** DQ-T0.5 already names this window and its reopen criterion (verify
  and exec the same descriptor). TB-7 widens what is checked, not the window.

## 5b. The system tor's floor (TB-14)

A `System` target runs whatever version its packages hold, so the floor is
the oldest tor that accepts everything the launch and the control client
send it. Each requirement is listed with the Tor ChangeLog entry that
introduced it (read in tor 0.4.9.14's `ChangeLog`). The newest sets the
floor. The macOS-only `CompiledProofOfWorkHash` is not sent on FreeBSD and is
not listed.

| What the launch or the client sends | Introduced in | The ChangeLog line |
|---|---|---|
| `ADD_ONION` with `PoWDefensesEnabled`, `PoWQueueRate`, `PoWQueueBurst` (each onion's proof-of-work defense) | **0.4.9.2-alpha** | "Add 3 more keywords to the ADD_ONION control command: PoWDefensesEnabled, PoWQueueRate and PoWQueueBurst" |
| The `pow` module those keywords configure | 0.4.8.1-alpha | "Implement proposal 327 (Proof-Of-Work)" |
| `SocksPort … ExtendedErrors` | 0.4.3.1-alpha | "Introduce a new SocksPort flag, ExtendedErrors" |
| `--list-modules` (the module check) | 0.4.1.1-alpha | "Add a \"--list-modules\" command to print a list of which compile-time modules are enabled" |
| `ADD_ONION` and `DEL_ONION` for v3 (`ED25519-V3`) onions, `HS_DESC` and `HS_DESC_CONTENT` events for them | 0.3.3.1-alpha | "It is now possible to create ephemeral v3 services using ADD_ONION" |
| `__OwningControllerFD`, the owning control connection | 0.3.3.1-alpha | "Tor can now start with a preauthenticated control connection created by the process that launched it" |
| `SETCONF HSLayer2Nodes` / `HSLayer3Nodes`, the guard pinning | 0.3.3.1-alpha | "Provide torrc options to pin the second and third hops of onion service circuits" (then named `HSLayer2Guards`; 0.4.5.1-alpha's entry uses today's names) |
| `GETINFO onions/current`, `HSFETCH` (the onion probe) | 0.2.7.1-alpha | "New \"GETINFO onions/current\" …"; "New HSFETCH command" |
| `--defaults-torrc` (a blank file) | 0.2.3 | "Document the --defaults-torrc option, and the new (in 0.2.3) semantics" |
| `DisableNetwork` (tests) | 0.2.3.9-alpha | "New \"DisableNetwork\" config option" |
| `GETINFO net/listeners/socks` | 0.2.2.26-beta | "New \"GETINFO net/listeners/(type)\" controller command" |
| `GETINFO ns/all` | 0.1.2.3-alpha | "There's now a GETINFO ns/... field" |
| `STATUS_GENERAL` / `STATUS_CLIENT` events, `GETINFO status/bootstrap-phase` | 0.1.2.6-alpha; 0.2.1.2-alpha | "server status events so controllers can learn about Tor's progress"; "Add a \"GETINFO /status/bootstrap-phase\" controller option" |
| `SafeLogging`, `SocksTimeout`, `AvoidDiskWrites`, `--GeoIPFile`, `Log notice file`, `SIGNAL NEWNYM`, `GETINFO version` | before 0.2.1 | the ChangeLog's entries for them are in the 0.1 and 0.2.0 series |
| `GETINFO process/pid` | no ChangeLog line names it | present in every release at or above the floor; the floor's launch test sends it |

The floor is 0.4.9.2: a tor of the 0.4.8 series refuses the `ADD_ONION`
keywords, so no onion could be published. The launch test runs at the floor
(a tor built from the signed 0.4.9.2-alpha source, installed root-owned) as
well as at the packaged versions, so a requirement this table misses fails
there. When the launch or the client starts sending something newer, the
floor moves with it in the same change: `floor` in the `System` row and this
table.

## 6. What breaks first if this is wrong

- **TB-7's environment clearing** removes variables tor itself may read. The
  managed launch passes everything as arguments (data directory, control
  port, SOCKS port, log, configuration files). The one dependence found so
  far is Windows `SystemRoot`, which the launcher sets from the OS; the
  crate's live lifecycle tests on each platform are where another would
  show.
- **The empty GeoIP table** maps no address to a country. Nothing the
  launch configures asks for one; a future typed knob that selects or
  excludes nodes by country (`{cc}` in `ExcludeNodes`) would silently match
  nothing, and needs a real GeoIP file pinned beside tor.
- **TB-2** leaves the daemon running when the managed Tor is absent or
  failing (the posture table). The risk is that this goes unnoticed. The
  announcement repeats once per backoff cap, and the Health boolean is
  false, so an operator or a monitor sees it.
- **TB-8** removes a path a developer may be using. A developer's own tor is
  the override tier's job, and it stays — gated like every tier, so on a pinned
  target it must name the `tor` in a directory holding exactly the pinned
  files. Pointing it at a full extracted Expert Bundle is refused
  (`pluggable_transports/` is not pinned); `COMPILING_DEBUGGING_TESTING.md`
  says how to stage one.
