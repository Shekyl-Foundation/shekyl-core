# Daemon configuration cutover — the option surface moves to Rust

**Status: OPEN — implemented and merged (#1088, merge `09402ea19`, 2026-10-17); `shekyld` a Rust binary in the Rust-binary PR (#1254, 2026-11-01: DC-Q13 amended, DC-Q19…DC-Q24 ruled, DC-F15…DC-F45 established; DC-F46 found and fixed 2026-12-06); open residue only: the FOLLOWUPS rows this brief owns (§2.2 step 8's parked Tor connector, §3's SOCKS credentials, §5.1's GUI stop and mainnet listener, §9's utilities), and the §10 carries; the Rust-binary PR's items for Rick were ruled 2026-11-02 (§1.1).** Every DC-Q ruled, the grammar's Part B folded in, PR-3 merged. Rule 126 is cited.
The input grammar is ruled and merged: Part A (#1067, merge `7cf70b7052`)
and Part B (#1068, merge `cd1d0cc8ed`). Its rules are the cursor rule
[`83-input-grammar`](../../.cursor/rules/83-input-grammar.mdc) and the
daemon's names are [`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) §5. This brief is
the single replacement of the 2026-10-13 draft, written under Rick's review
of that draft: the C++ is not canonical, so the configuration is designed in
Rust and the C++ appears only as what the cutover deletes. The brief owns
the mechanism. Option names, kinds, defaults, surfaces and diagnostic codes
are the grammar's and are cited, never restated. PR-3 (#1056), which the
cutover builds on, merged on 2026-10-15.

Anchors pinned to `dev` `d26148535e` (2026-10-15, the implementation pin).
The pre-flight that re-pinned them is
[`DAEMON_CONFIG_CUTOVER_AUDIT.md`](DAEMON_CONFIG_CUTOVER_AUDIT.md).

Identifier families (registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2): **DC-Q** the
questions and their rulings, **DC-F** findings established at source,
**DC-N** items Rick added at the ruling. The crates are `shekyl-options` (the
grammar's shared crate) and `shekyl-daemon-config` (IG-Q13).

---

## 1. Rulings and open questions

### 1.1 Ruled (Rick, 2026-10-13 and 2026-10-14)

| Id | Ruling | Where it lands |
| --- | --- | --- |
| DC-Q1 | Rust reads every option directly. Every Rust consumer takes its section of the typed configuration at construction. Every C++→Rust configuration push and every configuration parameter on a Rust start function is deleted in the cutover. A Rust-owned read-only snapshot serves only the C++ that still consumes values, and only shrinks. No C++ parses or relays configuration | §2, §3, §4 |
| DC-Q2 | The Rust parse runs before anything is constructed; nothing starts on a refusal. Diagnostics and exit codes are IG-11's. The ban file is read in Rust at parse | §2.2 |
| DC-Q3 | TOML at the per-network system path, `--config-file` replacing it whole; no environment layer; a command-line list replaces the file's whole; the file validated whole before anything applies; ownership and permission checks; one effective-configuration line; the daemon never writes its file (`INPUT_GRAMMAR.md` §0 R2, R6, R7; the `config-file` row) | §2.4 |
| DC-Q4 | No backward compatibility pre-genesis: `removed_flags.{h,cpp}` is deleted, not ported; refused features keep REJECTED rows in the Rust table (IG-10); an unknown name gets a nearest-name suggestion | §4 |
| DC-Q5 | An explicit `data-dir` is taken as given; the default layout keeps the network subdirectory. The defence against a directory serving the wrong chain is a network marker owned by this lane, in Rust, separate from the DC-N1 lock (IG-Q17, ruled 2026-10-13). DC-F1 is a separate chain-store check and no longer blocks the cutover. The regtest Tor skip, the regtest wipe and `check_block_rate`'s regtest skip are deleted: FAKECHAIN conforms to production | §2.5, §2.6 |
| DC-Q6 | The deletions and folds of `INPUT_GRAMMAR.md` §5 (UPnP and miniupnpc, `out-peers`, the debug knobs, `bg-mining-*`, and the rest). Runtime changes share the startup constructor (IG-12), implemented here | §2.7, §4 |
| DC-Q7 | SOCKS credentials are typed secrets, file only, held only in Rust, plumbed to the dialer. Home from the passwd entry and the known-folder API (IG-13, IG-Q14). The Windows default-directory split goes | §2.4, §2.5 |
| DC-Q8 | `utils/conf/shekyld.conf` is deleted; every launcher, the GUI sidecar and the Foundation configurations in `shekyl-dev` change in step; a recipe gate | §5 |
| DC-Q9 | Generated documentation and its gate (IG-9) | §5.3 |
| DC-Q10 | (a), an operator-configured public address: `clearnet-advertise`. (b) rejected; (c) died with UPnP | §2.8, §8 |
| DC-Q11 | The deletion table, extended by every ruling above | §4 |
| DC-Q12 | One cutover for the parse surface and every Rust consumer, based on PR-3 after it merges. The blockchain utilities keep their own option sets until IG Part B | §9 |
| Review of `057112b2` (Rick, 2026-10-13) | §3 is the Rust typed configuration by section with a "replaces" column; the C++ list lives only in §4. One RPC start call carrying the core handle. No configuration or Rust-derived value crosses to the zone host. The Rust-ownable runtime changes call their Rust owners. A Windows permission allowlist. §6 lists only failures the types cannot prevent. The snapshot recounted after IG-Q4 | throughout |
| Grammar §0 (Rick, 2026-10-13; merged with #1067) | `shekyld`'s process entry, `main()`, moves to Rust in this lane (the Windows service round, RT-16) | §2.2, DC-Q13 |
| The grammar's Part B (Rick, 2026-10-14; merged with #1068) | IG-12's contract: a row is marked runtime (`yes` or `no`, IG-9) and changed with `option set`, read with `option show`, whose sources include `runtime`; mining changes while running through `mine start` and `mine stop`, so `mine-address` and `mine-threads` are not runtime. IG-9's row gains `view` (DC-Q16). `mine` is the subject everywhere (IG-Q21). IG-13 per platform: one per-account root (the passwd home plus `.shekyl` on Linux, FreeBSD and macOS; `FOLDERID_LocalAppData` plus `Shekyl` on Windows); on Windows the run mode selects the daemon's root; on Linux, FreeBSD and macOS the config file is `/etc/shekyl/` and the data and log defaults sit under the per-account root. The daemon console's catalog (`INPUT_GRAMMAR.md` §13: `daemon status`, `daemon stop`, no successor for `pop_blocks`); the C++ console is not renamed and dies with R8 (IG-Q25). The utilities' fate (§14.1, IG-Q26) | §2.4, §2.5, §2.7, §2.9, §3, §4.2, §9 |
| DC-Q13 (Rick, 2026-10-14) | (b): CMake builds the executable and its `main` makes one call into Rust, which owns the process. The C++ remnant exposes one coarse entry pair, `run(snapshot)` returning a status and `stop()`, both `noexcept` and catching every C++ exception, so none unwinds through Rust frames. Rust's entry installs a panic hook that records the panic on standard error and, without waiting, in the log before the workspace's `panic = "abort"` ends the process (confirmed by Rick, 2026-10-14). One signal owner, Rust: `tools::signal_handler::install` is deleted from `Daemon::run`. The pair replaces the orchestration in `main.cpp` and `daemon.cpp`, and the C++ shrinks | §2.2, §4.2 |
| DC-Q14 (Rick, 2026-10-14) | A Rust runner owns the notify commands, fed chain facts by the C++ event sites (requirements in §2.10; the reaping hazard it removes is DC-F12) | §2.10, §4.2 |
| RT-16, Windows service mode (Rick, 2026-10-13; [`RPC_CHANNEL.md`](RPC_CHANNEL.md) RT-16, its Consequences, merged with #1070; the verbatim record is [`WINDOWS_SERVICE_RULING_2026-10-13.md`](../completed/WINDOWS_SERVICE_RULING_2026-10-13.md)) | `shekyld` itself answers the Windows Service Control Manager, in Rust, entered only through RT-16's declared service-mode switch, which is a daemon-config option. No wrapper process and no self-registration: installing is the installer's and `shekyl-cli`'s, and restart on failure is the SCM's failure actions, set at install. On POSIX nothing changes: systemd and launchd run the foreground process. A run-as-user daemon's home is always per-user (`%LOCALAPPDATA%` on Windows, never the roaming profile, whatever the token); a machine-wide home exists only in the declared service mode, and only when the installer created it. The SCM dispatcher needs the process entry, which is this lane's (DC-Q13) | §2.2, §2.4, §2.5, DC-Q17 |
| DC-Q15 (Rick, 2026-10-14) | The lock is `shekyld.lock` at the data directory's root, held through `flock` or `LockFileEx` and never deleted on exit. The marker is `shekyld.network` (TOML content, not a `.toml` name, so it is not mistaken for operator configuration), holding `network` and `network-id`, written by temporary file, `fsync`, rename and directory `fsync`, read only under the lock. Its refusals tell another network apart from the same network with a different network id (an earlier release's data after a regenesis: use a fresh `data-dir`) | §2.2, §2.6, §6 |
| DC-Q16 (Rick, 2026-10-14) | One generic set request and one generic show request, carrying the option's name and its value as text in the grammar's syntax, parsed by the table and routed to the row's owner. Show never returns a secret, only that it is set. Set needs the `node` grant; show discloses each row only under the grant the row names (the runtime-requests ruling below; `RPC_CHANNEL.md` RT-O24). Set accepts only rows marked Runtime and refuses any other with a code saying it is startup-only. Show reports each value's source (`default`, `file`, `cli`, `runtime`). The RPC lane names the methods | §2.7, §6 |
| DC-Q17 / IG-Q36 (Rick, 2026-10-14; RT-16 ruled 2026-10-13) | `service` is a switch, off by default, command line only (DC-Q18), with the grammar's `reserved` visibility until RT-W14 builds the service-manager dispatcher and public after: `shekyld` answers the platform's service manager (RT-16). It is accepted only where RT-16 defines it, Windows, and refused elsewhere with a typed code. The run mode selects one root, and every default path (`config-file`, `data-dir`, `log-file`) derives from it. On Windows a run-as-user daemon uses the per-account root (`FOLDERID_LocalAppData`) and `service` uses `%ProgramData%\shekyl\`, which only the installer creates (owner and access list: Administrators, SYSTEM and the service account); the daemon never creates the machine-wide root, and one that is missing, mis-owned or writable by others refuses with a typed code. Linux and macOS keep the `/etc/shekyl/` config files in every mode (R2). The REJECTED row `run-as-service` keeps its name with a new reason. The name and rows land in #1068; the mechanism, including the deletion of the elevation branch in `daemon_default_data_dir.cpp`, lands here. Both cite RT-16 by document. | §2.2, §2.4, §2.5, §6 |
| DC-Q18 (Rick, 2026-10-14) | `service` is command-line only (IG-7): the run mode selects the file, so a key in that file could only restate or contradict it, and on Windows the installer's service registration carries the command line. A `service` key in the file is refused. Only the grammar row's Surface cell changes | §2.4, §6 |
| Runtime requests and disclosure (Rick, 2026-10-14, with [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §6.4, RT-O23…RT-O27, PR #1073) | (1) IG-9's `view` field becomes the row's disclosing grant: `health`, `status`, `peers` or `config`, default `config`; `log-level`, `log-category` and the two P2P rate rows are `status`. (2) Every runtime row's default is writable as a value: a rate takes `unlimited` and `log-category` takes `none` (no per-category overrides); an empty category list never means logging off. (3) `/pop_blocks` has no grammar successor; it is an armed test lever (RT-O9.2), RT-W10's. §6.4: the requests are `option_set` and `option_show`, JSON-RPC methods only; `option_set` is in the `node` grant, which is setting every runtime row; set is all or nothing over infallible applies; a secret row carries `secret: true` and `set`, never a value; refusals carry the IG-11 diagnostics in the error's `data` member under one new code; one lock over a set, one audit line per set | §2.7, §4.2 |
| RT-W14's start reporting (Rick, 2026-10-14) | Under the SCM the Rust entry reports `SERVICE_START_PENDING` with checkpoints and wait hints through steps 2 to 8 of §2.2, and `SERVICE_RUNNING` only when RT-15's rendezvous is published. Without it the SCM's start timeout of about 30 seconds kills the service (error 1053): the managed Tor's bootstrap alone may take 300 seconds (line 757 of `src/p2p/net_node.inl` at `e8838b0095`) | §2.2 |
| Inbound cap deleted (Rick, 2026-10-14; `INPUT_GRAMMAR.md` IG-Q40) | `p2p-inbound-max` is deleted and `in-peers` is a REJECTED row (IG-10) whose reopener is a byte quota for metered links (§8). The Rust descriptor safety bound (`InboundCeiling`) is the only inbound bound and is unchanged; the daemon does not raise its own descriptor limit. The unbounded cases (Windows, an unlimited or unreadable limit, an unreadable count, headroom past the counter) behave as today and stay PWD-B1's (the FOLLOWUPS row on a Windows node's inbound bound); their warnings name nothing the operator can set. Adversarial per-session cost stays with PWD-B12 and PWD-B1. The runtime set is four rows, and a set builds then applies, with no check step (§2.7). A refused inbound connection is tested against the real bound, on Unix only (§5.2). The benchmark scripts take `clearnet-listen none` and the Foundation configurations in `shekyl-dev` drop `in-peers` in the cutover (§5.1). PWD-I7 closes with this ruling | §2.7, §4.2, §5, §6, §8 |
| The Tor binary (Rick, 2026-10-15; TSR-F8, [`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md), merged #1077; `INPUT_GRAMMAR.md` IG-Q41) | `SHEKYL_TOR_BINARY` becomes the config key `tor-file`, a path accepted only with `tor = managed`. Its default is today's location: `tor/tor` beside the running executable, else the version-exact bundle directory under `/opt/shekyl/` on Unix. A set value is verified against the pin exactly as a discovered binary is, with no fall-through to discovery (`discover_and_verify_at`). The environment tier leaves the shared discovery function, so the wallet loses it too and keeps its settings-file path (IG-13) | §3, §4.2, §5.3 |
| The cutover's residue (Rick, 2026-10-17, after #1088) | (1) Implement DC-Q7: SOCKS credentials are carried on the dial through `shekyl-socks`'s RFC 1929 sub-negotiation (#1112). The daemon sets no isolation key and dials onions only (personas live in the wallet's own Tor, PWD-E9), so a credential authenticates to the operator's own proxy and displaces nothing. Given as a pair or refused, file only, shown as `set`, never in the snapshot, with a live test through an authenticating SOCKS5 proxy. (2) Regtest keeps `tor = managed` (R3); every harness passes `--tor off`. (3) The inbound-cost bench runs with `--tor off`. (4) No `db-sync-mode` row (IG-Q4); the DRS lane decides whether its bench measures the one mode or retires with LMDB. (5) The four `shekyl_daemon_tor_*` exports, their `shekyl_ffi.h` declarations, `daemon_tor_ffi.rs` and `blocking.rs` are deleted ([`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md) §9; Rick, 2026-10-17). (6) Step 8's bounded Tor wait is acceptable on testnet until `TSR-F1`, provided a bootstrap that does not finish never refuses the start and the node proceeds on the connectors it has. (7) A bounded flush in `shekyl-logging` (#1112), draining until the queue is empty or a deadline passes, called last on the stop path after the lock release and by the logging tests before they read output. (8) `wallet.py`'s `start_mining` is deleted by the RPC lane. (9) The utilities' reach to the service-mode store waits on RT-W14 and the redb-cutover utilities rewrite (FOLLOWUPS). Items 1 and 7 are this lane's next PR | §2.2, §2.5, §3, §5.1 |
| DC-Q13, amended (Rick, 2026-11-01; the Rust-binary PR, #1254) | The entry is DC-Q19's: rustc links `shekyld` and Rust owns `main` through `std::rt::lang_start`; the C++ remnant is the callee, reached through a plain-Rust `Remnant { run, stop }` pair (`rust/shekyl-daemon/src/remnant.rs`) bound to the C++ exports `shekyl_remnant_run(const ShekylDaemonSnapshot*) noexcept` and `shekyl_remnant_stop() noexcept` (`src/daemon/daemon.cpp`, declared in `daemon.h`); `Remnant::run` is an `unsafe fn`, its contract the snapshot pointer's validity for the call. The rest of DC-Q13 stands: the panic hook, one signal owner, `noexcept` and exception-catching at the boundary, `run`'s status as the exit status | §2.2 |
| DC-Q19 (Rick, 2026-11-01; deletion list completed 2026-11-02) | `shekyld` is a Rust binary. `rust/shekyld` is a `[[bin]]` crate whose `main` collects `std::env::args_os` and calls `shekyl_daemon::main` with the remnant pair. `std::env::args_os` is the daemon's argument vector on every target, the stack-overflow guard and the `SIGPIPE` disposition are `lang_start`'s, and RT-16's SCM dispatcher (RT-W14) has the process entry it needs. The daemon image (`rust/shekyl-daemon-image`) is retired with the C++ executable it existed for: `shard_view.rs` moves into `rust/shekyld` intact (and on 2026-11-12, #1344, into `rust/shekyl-node`, where the fetch scheduler is built: `rust/shekyld` is its `main` alone), `SHEKYL_FFI_LINK_LIBS` is plain `shekyl_ffi` (DC-F26). **The approved deletion list** (what leaves with the C++ executable, and nothing else without a ruling): the C++ `main` (`src/daemon/main.cpp`), the `ShekylDaemonEntry` `repr(C)` struct, `shekyl_daemon_main`, the entry layout assertion and its unit test, `ArgumentVector::from_process_entry` (DC-F15, DC-F16); the snapshot fields with no C++ reader — `fixed_difficulty`, `txpool_weight_max`, `mine_address` (with `ShekylMineAddress`, `MineOwned` and the boxed header in `Leased`), `mine_threads`, and `data_dir` (ruled 2026-11-02; the chain is the Rust store) — from `shekyl_ffi.h` and `daemon_snapshot_ffi.rs`, leaving five, pinned on both sides (DC-F25); the gate `scripts/ci/check_snapshot_readers.py` compares the structure against its readers — a read of every member under `src/` through a variable of the snapshot's type — and fails on a member without one, with no exemption table (`ffi-signatures.yml`); the `shekyl_log_install_tracing_forwarder` C export, its `shekyl_ffi.h` declaration and its C test (DC-F19); `tools::setup_crash_dump` (DC-F27); `src/common/stack_trace.{h,cpp}`, the `stack_trace` library, `enable_stack_trace`, its link into `unit_tests`, the hook's unit test and the libunwind dependency (DC-F27; `FindLibunwind.cmake` goes with it); the trailing `rpc` in `tests/unit_tests/CMakeLists.txt` (DC-F30). `dev-difficulty` stays: `rust/shekyl-node/src/lib.rs`'s `rules_of` reads `config.dev.difficulty` into `ChainRules::new`, and the node's tests use it. DC-F26's fold as corrected by DC-F30 is accepted: `shekyl-ffi` re-exports `rust/shekyl-daemon-ctl` (the `shekyl_daemon_ctl_*` exports alone) for `unit_tests`' transport, and the crate leaves with the C++ console (R8) | §2.1, §2.2, §2.9, §4.2 |
| DC-Q20 (Rick, 2026-11-01) | One home for the build identity. `cmake/Version.cmake` owns the version, its tag, `SHEKYL_VERSION_IS_RELEASE` and `SHEKYL_RELEASE_NAME` (a literal in `src/version.cpp.in` until now), and passes them to every cargo invocation; the leaf crate `rust/shekyl-version` reads them with `option_env!` (`VERSION_FULL`, `RELEASE_NAME`, `IS_RELEASE`; absent reads `-unknown` and not a release, never a tagged build by default) and holds `PROTOCOL_VERSION` as a Rust constant. `shekyld`, `shekyl-cli` and `shekyl-wallet-rpc` read the crate. `SHEKYL_PROTOCOL_VERSION` is deleted from `src/cryptonote_config.h` (DC-F24) | §2.2 step 2, §4.2 |
| DC-Q20, amended (Rick, 2026-12-19) | There is no release name. A banner prints the project's name once, `Shekyl (v<version>)`, as fixed text, so `SHEKYL_RELEASE_NAME`, `RELEASE_NAME` and the build table's `release_name` are deleted. The build identity is the version and whether it is a release | `rust/xtask/matrix.toml`, `rust/shekyl-version` |
| DC-Q21 (Rick, 2026-11-01) | The hardening is the binary's, and it is read off the binary. (1) `shekyl_ffi::platform::harden_process` is the first statement of `shekyl_daemon::main`, before an argument is read, for a start, `--config-verify` and client mode alike. Every Unix: `setrlimit(RLIMIT_CORE, 0)` on both bounds. The runtime's `SIGSEGV`/`SIGBUS` handler stays: a guard-page fault prints "has overflowed its stack" and aborts, any other fault re-executes under the default disposition and ends the process by the signal; a `SIGSEGV` *sent* with `kill(2)` is absorbed once, which is not a crash (DC-F34, the check that mistook it for one). On FreeBSD the runtime misses a spawned thread's guard page, so an overflow on any thread but `main` ends by `SIGSEGV` without the message (DC-F35, std's defect, pinned by the test). Linux, in addition: `prctl(PR_SET_DUMPABLE, 0)`. FreeBSD, in addition: `procctl(P_PID, 0, PROC_TRACE_CTL, PROC_TRACE_CTL_DISABLE)`. macOS: the Unix step alone. Windows: the process forbids its own dumps from inside, as on Unix (DC-F38, review 3 §4). `harden_process` installs a top-level unhandled-exception filter that ends the process at once with `TerminateProcess` and the exception's code as the exit status (`0xC0000005`, `0xC00000FD`), so Windows Error Reporting's fault path, which runs after that filter, never sees the fault: no dump and no report whatever the machine's `LocalDumps` or reporting policy; Rust's stack-overflow handler is vectored and continues the search, so its message precedes the exit. The panic hook ends the process the same way with `0xC0000409`, the code `abort` reports, because `abort` on MSVC is `__fastfail`, which passes no filter. Not covered: fail-fast paths the process does not route — an allocation failure's abort, heap corruption the OS heap detects, a `/GS` check in C++. For those the installer's `ExcludedApplications\shekyld.exe`, written in the 64-bit registry view and removed by the uninstaller (`contrib/packaging/windows/shekyl.nsi`; DC-F36 is the view it first landed in), is the backstop against a report leaving the machine, and an administrator's `LocalDumps` policy can still capture a dump of those cases; the operator guide says so. `tests/dc_q21_a_fault_ends_with_its_code.rs` is the check (a fault, an overflow, a panic: the code, the message, no dump in the default `LocalDumps` folder); on a machine with a `LocalDumps` policy it is the check that can fail, and Rick's is the one that has one. It fails closed: a process that cannot apply a step prints the call and its error on standard error and exits 1 without starting (DC-F21). (2) The link hardening of record — the root `CMakeLists.txt`'s `LD_SECURITY_FLAGS` and `STATIC_FLAGS` — reaches `shekyld` through `corrosion_add_target_local_rustflags` (DC-F23). (3) `scripts/ci/check_binary_hardening.sh` reads the staged binaries per object format — ELF: PIE, `GNU_STACK` without `E`, `GNU_RELRO`, `BIND_NOW`, no `RPATH`/`RUNPATH`; PE: PE32+ with `DYNAMIC_BASE`, `HIGH_ENTROPY_VA` and `NX_COMPAT`; Mach-O: `MH_PIE`, no `MH_ALLOW_STACK_EXECUTION`, no `LC_RPATH` — on `shekyld`, `shekyl-cli` and `shekyl-wallet-rpc`, in `build.yml` (Ubuntu, macOS, MSVC) and on every `depends.yml` leg with that leg's own tools (rule 47: a format no tool can parse fails) | §2.2 step 1, §4.2 |
| DC-Q21, amended (Rick, 2026-11-02) | On Windows `harden_process` also calls `SetErrorMode(SEM_NOGPFAULTERRORBOX \| SEM_FAILCRITICALERRORS \| SEM_NOOPENFILEERRORBOX)`, so a fault raises no interactive dialog and the process ends by the fault; it is in-process state and not a dump control; the dump control on Windows is the top-level exception filter and the panic hook's termination (DC-F38), the installer's WER exclusion is reporting's backstop for the fail-fast paths, and a `LocalDumps` policy reaches only those. Raised from the PR as a deletion-or-keep item; kept as this amendment | §2.2 step 1 |
| DC-Q22 (Rick, 2026-11-01) | The remnant prepares nothing. `shekyl_remnant_run` loses every start chore inherited from the C++ `main` (DC-F18): `tools::on_startup` (its crash handler, locale probe, glibc 2.25 warning and OpenSSL init), the FAT32 warning, `create_directories_if_necessary` on a directory Rust has already created and locked, the banner the IG-14 announcements replaced, and the tracing-forwarder install, which is Rust's: `shekyl_logging::install_tracing_forwarder`, called by `run` right after `init` succeeds (DC-F19). What remains of `run` checks the snapshot's field count, runs the client command or constructs `Daemon`. The `STACK_TRACE` `__cxa_throw` hook is in no binary: `common/stack_trace.cpp`, `enable_stack_trace` and the libunwind dependency are deleted (DC-F27; DC-Q19's deletion list, 2026-11-02). Rust is the one owner of the process's signals, its panic and its crash output | §2.2, §4.2 |
| DC-Q23 (Rick, 2026-11-01) | **SUPERSEDED 2026-11-05 (the p2p remnant cutover): Corrosion, the `external/corrosion` submodule, `shekyld_remnant`, `shekyl_rust_link_cxx_closure` and `cmake/RustLinkUndefined.cmake` are deleted; there is no C++ closure for `shekyld` to link. The Rust binaries are built by one cargo invocation under the `shekyl_rust_bins` CMake target (`cmake/BuildRust.cmake`), staged into `RUNTIME_OUTPUT_DIRECTORY`; the measurement-spans feature reaches cargo through `_shekyl_rust_bin_features`. The ruling as made:** Corrosion is the CMake-to-cargo bridge: vendored as a submodule at `external/corrosion`, pinned to v0.6.1 (`1499b14`, MIT), `add_subdirectory` only and never `FetchContent` (gitian and depends build offline). `corrosion_import_crate` makes `shekyld` an imported CMake target built by `cargo-build_shekyld` and staged into `RUNTIME_OUTPUT_DIRECTORY`; `src/daemon` builds the static library `shekyld_remnant`, and `shekyl_rust_link_cxx_closure` (`cmake/BuildRust.cmake`) walks its link libraries into local link arguments, excluding `shekyl_ffi` so the single Rust image holds, in one `--start-group … --end-group` with `--undefined-glob=shekyl_*` on GNU-ld targets (DC-F20). Flags reach rustc only through `corrosion_add_target_local_rustflags`, never `corrosion_add_target_rustflags`, which sets `RUSTFLAGS` and replaces `rust/.cargo/config.toml`'s `+crt-static` on the MSVC targets. `cmake_minimum_required` is 3.22. Temporary: Corrosion is retired with the last C++ archive | §2.2, §4.2 |
| DC-Q24 (Rick, 2026-11-01) | `/GS-` is dropped from the MSVC definitions (root `CMakeLists.txt`): the compiler's stack-buffer security checks stay on in every C++ object the Rust binary links, and the comment in its place records the absence (DC-F22) | §4.2 |
| Mining at start (Rick, 2026-11-02; `INPUT_GRAMMAR.md` IG-Q21 amended, the review of #1254) | A new row `mine`, kind one-of `on`/`off`, default `off`, both surfaces, help "Start the miner at start, to mine-address." (not `mine-start`: `mine` is the subject, IG-Q21). `mine-address` has no default and starts nothing, help "The address the miner pays."; `mine = on` with no `mine-address` is refused at parse (IG-11, `config.value.requires`, exit 2) naming `mine-address`. `mine-threads` is the node's thread count for the start-time miner and for `start_mining` when the request names no count; a count above the host's parallelism is refused by the configuration check (`verify::walk`), exit 2. With `mine = on` the node calls `Mining::start(config.mine.threads)` once after it opens; the miner idles until a job is posted; `start_mining` and `stop_mining` act on the running node, and a restart returns to the configuration. The effective-configuration line shows `mine-address` shortened to its first and last eight characters; `option_show` gives the full value under its grant. The miner mines only on a chain sync calls `Synced`; a node alone on its network with a connector on has `NoView` and does not mine (CS-Q2 step 8, `P2P_3_CHAIN_SYNC_BRIEF.md`), so mining alone is declared with `clearnet = off` and `tor = off` or a closed peer list, and `dev-sync` is not that lever (DC-F41). Tested on regtest at `dev-difficulty = 1` with both connectors off: `mine = on` mines a real block with no RPC call; `mine = off` with an address mines nothing until `start_mining`; `mine = on` without an address exits 2; a thread count above the host's exits 2 | §2.7, §3; `INPUT_GRAMMAR.md` §5 |

### 1.2 Open before implementation

Nothing for the cutover. #1083 (the managed Tor launcher reads only its
own configuration, and starts on Windows) is a prerequisite of the Tor
supervisor, not of this cutover.

---

## 2. The mechanism

### 2.1 Ownership

`shekyl-daemon-config` builds the daemon's table from `shekyl-options`
(IG-15) and owns precedence, the per-network file, the permission checks,
the lock, the marker, the effective-configuration line, and the typed
configuration: one section per Rust owner (§3). The composition root is the
binary crate `rust/shekyld` (DC-Q19; until the Rust-binary PR it was the
daemon image, `rust/shekyl-daemon-image`, the staticlib the C++ executable
linked, retired with that executable).
The parse result is held in Rust for the life of the process. Each Rust
owner takes its section when it is constructed and holds it; nothing
re-reads configuration later.

Cross-option constraints are types, so a contradiction cannot be built
(`INPUT_GRAMMAR.md` §4): the clearnet posture is `Off` or `On { listen,
socks, advertise }`, the Tor posture is `Off`, `Managed` or `Operator {
socks, onion }`, a SOCKS endpoint for a connector that is off does not
exist, and an offline node is the product of the two being off (IG-Q3).

What crosses the FFI after the cutover, and nothing else:

- Rust to C++: the remnant's entry pair, `shekyl_remnant_run(snapshot)`
  and `shekyl_remnant_stop()` (DC-Q13 as amended, DC-Q19), and the one
  runtime request that still reaches the miner (§2.7).
- C++ to Rust: the core handle, once, to the RPC start (§2.3); the core's
  tip, published as it changes (`shekyl_core_publish_tip`, line 398 of `rust/shekyl-ffi/src/dialer_ffi.rs` at `e8838b0095`,
  called from `src/cryptonote_core/blockchain.cpp`; both gone with the host in PR #1272); chain facts for the
  notify runner (§2.10).

### 2.2 The start sequence (DC-Q13, amended by DC-Q19)

1. `shekyld`'s `main` is Rust's (`rust/shekyld/src/main.rs`, DC-Q19):
   rustc's entry runs `std::rt::lang_start`, which collects the argument
   vector, installs the stack-overflow guard and the `SIGPIPE` disposition,
   and `main` calls `shekyl_daemon::main` with the remnant pair. Rust owns
   the process from its first instruction.
   **The hardening comes first** (DC-Q21): before an argument is read,
   `shekyl_ffi::platform::harden_process` zeroes `RLIMIT_CORE` on every
   Unix, clears `PR_SET_DUMPABLE` on Linux, disables tracing with
   `procctl` on FreeBSD and sets Windows' error mode (the 2026-11-02
   amendment); a process that cannot apply a step says so on standard
   error and exits 1. The runtime's stack-overflow handler is left in
   place (DC-F34): a fault ends the process by `SIGSEGV` with no core, an
   overflow by `SIGABRT` with the runtime's message (on FreeBSD, by
   `SIGSEGV` without it, DC-F35), and
   `rust/shekyl-process/tests/dc_q21_a_fault_ends_by_signal.rs` is the check.
   **A panic is never silent.** The workspace builds with `panic = "abort"`
   in both profiles (`rust/Cargo.toml`, lines 671 to 676), so a panic cannot
   be caught and turned into an exit status, and an unwind across the C++
   frames below would be undefined anyway. The entry therefore installs a
   panic hook first (Rick, 2026-10-14). It records the panicking thread's
   name, the panic's message and its location, and it never blocks:
   standard error first, written directly with no lock taken; then the
   log, only through a non-blocking attempt that is skipped if it would
   wait, because the panicking thread may hold the logging lock. Then the
   process aborts. The abort's crash status is distinct from the
   configuration refusal's 2 and the runtime failure's 1 (IG-11), so a
   supervisor tells the three apart. Both start-time files survive an
   abort intact: the lock is an operating-system lock the kernel releases
   with the process, and the marker is only ever replaced by a renamed,
   flushed temporary file (§2.6).
   **`service` before and after RT-W14.** The SCM dispatcher, the
   `SERVICE_START_PENDING` checkpoints and wait hints through steps 2 to 8,
   and `SERVICE_RUNNING` once RT-15's rendezvous is published are RT-W14's
   (`RPC_CHANNEL.md`, RT-W14, which waits on RT-W10), built on this entry:
   without them the SCM's start timeout of about 30 seconds kills a start
   that the managed Tor's bootstrap alone can stretch to 300 seconds (error
   1053). Until RT-W14 lands, the `service` row has the grammar's
   `reserved` visibility (IG-9, IG-10), as `rpc-listen` has for RT-W10
   (`INPUT_GRAMMAR.md` §5): it is not accepted, and its refusal names RT-W14.
   The grammar lane sets the row's visibility (Rick, 2026-10-14).
   Everything else `service` selects is built here and switched on by
   RT-W14: the root by run mode, the machine-wide root's checks (§2.4), and
   the elevation branch's deletion.
2. Rust takes the `argc`/`argv` from step 1 (IG-Q2), resolves
   the run mode (`service`), `--network` and `--config-file`, checks the file's permissions (§2.4),
   reads and validates it whole, applies the command line over it per key,
   resolves every path (§2.5), reads the ban file, and constructs the typed
   sections. `--help` and `--version` are answered here. A refusal renders
   through IG-11 and exits with status 2; nothing below runs.
   **The argument vector.** The value is `ArgumentVector`
   (`rust/shekyl-ffi/src/argument_vector.rs`), built by `from_os_strings`
   from `std::env::args_os`, which `lang_start` filled on every target
   (DC-Q19). The snapshot export decodes the caller's narrow argv instead
   (`from_narrow_argv`: Unix bytes, Windows active code page): that list is
   the importer's and the test binary's, not the process command line.
   **Rust process entry — RULED AND BUILT (DC-Q19, 2026-11-01).** The
   binary's entry runs `lang_start`, so `args_os` agrees with the process
   argv on every target, the stack-overflow guard is installed, and
   RT-16's SCM dispatcher has its process entry.
   **Client mode — deleted 2026-11-03 (R8, DC-N2).** A positional word used
   to make `shekyld` a client of a running daemon. That path is gone. A
   positional word is refused at parse, before the daemon loads. The words
   live on `shekyl-cli` (`INPUT_GRAMMAR.md` §13).
   **The walk, and the configuration check** (`INPUT_GRAMMAR.md` IG-Q58…
   IG-Q62). Before step 3 creates anything, Rust walks every refusal steps
   3 to 6 make, with nothing created, locked or latched: whether the
   account could create the data directory and open the lock file
   (`Lock::creatable`), whether the host has a network id, the marker read
   and not written (`marker::read`), whether the account could create the
   log directory and open the log file (`log_location_creatable`), the
   owner values judged and not latched (`check_seed_epoch`,
   `check_settlement_schedule`), and the managed Tor's pin read and not
   started (`tor::pin_warning`, a warning under TB-2, in the posture's
   install sentence and its held sentence for a link that is not up; a
   missed discovery names the paths it searched).
   Each effect below calls its question first, so a decision is written once. With
   `--config-verify` the process stops here: a refusal is start's own,
   through IG-11 with exit 2 (1 for a host with no network id); on
   acceptance standard output carries the account checked and the
   effective-configuration line, standard error the development levers,
   the posture, the walk's warnings and, run as uid 0, a warning that
   root's account was certified. Exit 0 certifies the calling account in
   the calling environment, so tooling runs the check as the account that
   will start, on the host; it takes no lock, so it runs while the daemon
   is up. A port in use, Tor's bootstrap, disk space and mandatory-access
   policy are outside its verdict. The test `config_verify_accepts_and_
   creates_nothing_even_while_the_lock_is_held` (`verify.rs`) holds the
   claim. On Windows the creatability questions see existence, kind and
   the read-only attribute; a DACL that denies the account is found by
   step 3's own create.
3. Rust takes the data-directory lock, `shekyld.lock` (DC-N1, DC-Q15),
   through `flock` or `LockFileEx`, and holds it for the life of the
   process; the file is never deleted. There is no lock today:
   `tools::file_locker` (`src/common/util.h` at `ac3836de90` (lines 101–105))
   has no caller, and the comment at
   line 487 of `src/cryptonote_core/cryptonote_core.cpp` at `d26148535e`
   says "try to lock it" over code that only creates the directory.
4. Under the lock, Rust checks the network marker (§2.6), writing it when
   the directory holds no daemon store.
5. Rust initialises logging from its section, then emits the required
   announcements: the effective-configuration line, every `dev-` lever set,
   and the posture line (Tor-only, clearnet-only, offline), to the log and
   to standard error whatever the level (IG-14).
6. Rust installs the one signal handler and, if the Tor posture is
   `Managed`, starts the managed Tor's supervisor (Rick, 2026-10-14): one
   Rust owner of the state machine `Bootstrapping`, `Usable`, `Degraded`,
   `Restarting`, where *usable* is defined by a self-dial probe. Start is
   the supervisor's first iteration, with no separate bootstrap-failure
   path: a bootstrap that does not finish is capped backoff, retried
   forever, never a start refusal. The SOCKS endpoint is a value the
   supervisor publishes, never configuration. The Tor lane's Round 0 is
   [`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md) (merged #1077): §4.3 the state
   machine, §4.7 the launch. Nothing that serves peers or clients starts yet.
7. Rust fills the snapshot (§2.9) and calls the remnant's `run(snapshot)`
   on a thread of its own, `shekyld-run`, whose 2 MiB stack Rust states
   so `RUST_MIN_STACK` cannot change it (DC-F21). The remnant prepares
   nothing of its own (DC-Q22): it checks the snapshot's field count and
   constructs. C++ constructs core, which publishes its tip
   (`shekyl_core_publish_tip`), then the protocol handler and what remains
   of `net_node`, and calls the RPC start once with the core handle (§2.3).
8. Only then does Rust start the zone host, its listeners and the dialer,
   each from its section: a peer that connects earlier would find no tip
   to handshake with and no protocol handler to receive its messages.
   Step 8 does not wait for the managed Tor ([`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md)
   §11): the Tor connector starts parked on its link and resumes when the
   supervisor publishes `Usable`, which is also what keeps the SCM start
   (RT-W14) off the bootstrap time. The link is the Tor lane's
   (`TSR-F1`; its increment 5 replaces the zone host's proxy slot with it);
   until it lands, the Rust `main()` drives today's `DaemonTorControl` and
   awaits its start at step 8, bounded by the bootstrap deadline, after
   which the node runs clearnet-only with a warning (FOLLOWUPS: the parked
   Tor connector). Rick accepted this wait on testnet until the link lands
   (2026-10-17), on the condition the code meets: a Tor start that fails or
   passes its deadline never refuses the start, and the node proceeds on
   the connectors it has.
9. Stop is Rust's, and there is one stop path, fed by the POSIX signals,
   every Windows console event (Ctrl-C, Ctrl-Break, window close, logoff,
   shutdown), and the SCM's stop and pre-shutdown controls (DC-F13). The
   handler stops the dialer and the zone host, then stops the RPC. Then two
   stops run in parallel (Rick, 2026-10-14): the remnant's `stop()` with
   the join of the `run` thread, and the managed Tor supervisor's
   teardown ([`TOR_SUPERVISOR.md`](TOR_SUPERVISOR.md) §4.7, merged #1077). The lock
   is released last, after both. `run` and `stop` are `noexcept` and catch every C++ exception;
   `run` returns its status to Rust, which becomes the exit status.

   **The stop triggers are one module, `shekyl-process` `stop`, shared by
   every Shekyl program**: `shekyld`, `shekyl-wallet-rpc`, `shekyl-cli` and
   `shekyl-rpc-tunnel` (Rick, 2026-11-20). On Unix they are `SIGTERM`,
   `SIGINT` and `SIGHUP`; on Windows, every console event. `Stops::arm`
   opens the streams on a thread and runtime of their own, which live as
   long as the process, so a program's runtime ending does not end them.
   The first stop is a clean stop. In the daemon it reaches the one latch
   (`shekyl-daemon` `stop`) beside the RPC's `daemon_stop`, the owner's
   socket going, the owning connection closing and a fatal end. A signal
   that arrives after a stop that was not a signal is a first stop.
   - **A second stop exits at once with status 130 and no cleanup** (Rick,
     2026-10-14, restated 2026-11-20): `SIGINT`, `SIGTERM` or any Windows
     console event after the first stop, through `_exit` on Unix and
     `TerminateProcess` on Windows, from the stops' own thread. **A `SIGHUP`
     never counts as the second stop** (Rick, 2026-11-21): the escape is for
     a person pressing Ctrl-C again, and a closing terminal under bash sends
     two hangups 0.1 ms apart, the kernel's and the shell's. Kill safety is
     the guarantee: every program's next start takes over or clears what a
     kill left (the rendezvous record, a socket file, the registry value).
     The systemd units count exit 130 as clean (`SuccessExitStatus=130`):
     an operator forced the stop, so the unit does not restart it, as the
     FreeBSD scripts already did not.
   - **Each program arms where its stop starts to matter.** The daemon arms
     at step 6, after the node opens; a stop before that is the signal's
     default death. The wallet RPC arms before it binds its listener, so a
     stop in the bind window is a clean stop that removes the socket. The
     tunnel arms before its listener too. The CLI arms when it starts its
     in-process wallet RPC server.

   **An inherited ignore of a stop stays ignored** (Rick, 2026-11-08 for
   the daemon; every program, 2026-11-20). The observation is
   `shekyl-process` `stop::Inherited`, read once at start, before anything
   installs a handler.
   - **Unix:** the dispositions of `SIGINT` and `SIGHUP`, read with
     `sigaction` and a null new action. The request is `SIG_IGN`. A
     non-interactive shell sets it on `SIGINT` for a background list
     (`sh -c 'shekyld &'`), and `trap "" INT` sets it too. An interactive
     `&` does not: job control leaves the disposition alone, and the
     terminal signals the foreground process group. `nohup` sets it on
     `SIGHUP`. An ignored signal's stream is not opened, so it stays as the
     parent left it. An ignored `SIGINT` is announced once (IG-14), naming
     the program: "Ctrl-C is off because the program that started shekyld
     asked for it. Stop it with SIGTERM or the service stop." An ignored
     `SIGHUP` is not announced: keeping it is what `nohup` asks for.
     `SIGTERM` is always taken. Tested by a child whose dispositions are
     set between fork and exec (`rust/shekyl-process/tests/stop_triggers.rs`,
     `tests/interrupt_inherited_ignore.rs`, and the wallet RPC's
     `tests/stops.rs`).
   - **Windows:** the request is the inherited "ignore Ctrl-C" attribute
     (`SetConsoleCtrlHandler(NULL, TRUE)`). No documented call reads it, so
     the observation is unreadable and no program invents a value.
     `start /b` does not set the attribute; it only shares the parent's
     console. Every program opens its console handlers either way. Opening
     them does not clear the attribute, and Windows does not deliver Ctrl-C
     while it is set. The daemon, the wallet RPC and the tunnel announce on
     every start the stops that work whatever it holds, naming the program:
     "Stop shekyld with Ctrl-Break or by closing its window. Ctrl-C stops
     it too, unless the program that started it asked for Ctrl-C to be
     ignored, which Windows does not let shekyld read." The CLI does not:
     its console is the operator's own. `shekyld` has no service-control
     handler, so the line names no service stop. Measured on Windows Server
     2025, 2026-11-08: a daemon started from a process chain that ignored
     Ctrl-C did not stop on it, and Tor, which shares its console, did not
     either; with the attribute cleared before the start, Ctrl-C stopped it
     in 1.5 s (`TOR_SUPERVISOR.md` §7).

`tools::signal_handler::install` in `Daemon::run`
(line 272 of `src/daemon/daemon.cpp` at `e8838b0095`) is deleted:
one process has one signal owner. The orchestration in
`src/daemon/main.cpp` and `src/daemon/daemon.cpp` is replaced by the entry
pair, and `main.cpp` itself is deleted with the Rust binary (DC-Q19).

### 2.3 RPC: one start call

`shekyl_daemon_rpc_start` today takes the core pointer and eight
configuration values
(lines 78 to 88 of `rust/shekyl-daemon-rpc/src/ffi_exports.rs` at `e8838b0095`),
and C++ calls it once per listener from a loop over admin and restricted
instances (lines 175, 194 and 287 to 326 of `src/daemon/daemon.cpp` at `e8838b0095`).
After the cutover it takes the core handle and nothing else. The Rust
server builds its whole listener set from the RPC section: every
`rpc-view-listen` endpoint at the `view` preset (`RPC_CHANNEL.md` §6.1),
loopback only by RT-14 ([`RPC_CHANNEL.md`](RPC_CHANNEL.md), RT-14), the
origin list, and the one connection cap. No plaintext listener holds the
full grant set: the owner's socket and the `rpc-listen` channel do (RT-W12). There is no per-listener C++ loop and no admin-or-restricted
parameter; the C++ `rpcs` vector, the second `core_rpc_server` built for the
restricted port, and `core_rpc_server::init`'s reading of options go.

### 2.4 The config file (DC-Q3)

The default location (DC-Q17, IG-13): on Linux, FreeBSD and macOS the
`/etc/shekyl/` files, the daemon having one run mode there (R2); on Windows the root of the run mode, the
per-account root (`FOLDERID_LocalAppData`) for a run-as-user daemon and
the installer-created `%ProgramData%\shekyl\` with `service`. The file in
the root is chosen by the network. Precedence and the missing-file rule are the `config-file` row
of `INPUT_GRAMMAR.md` §5: a missing file at the default path is the
defaults, stated in the effective-configuration line; a missing file at a
path the operator named refuses with a code naming the path. The network and
`service` are command-line only, because they choose the file (DC-Q18).

The checks run in this order, so that no value from an unsafe file is ever
read:

1. Open the file and judge the opened handle, not the path: a symbolic link
   is judged by its target.
2. Refuse if the file, or any directory from it to the root, can be written
   by anyone outside the permitted principals.
3. Read and parse the whole file; refuse on any defect (IG-11).
4. If the parsed file holds a secret, refuse if the file can be read by
   anyone outside the permitted principals.
5. Apply.

The permitted principals are root and the daemon's account on Unix, and for
reading a file that holds a secret also the daemon's group (Rick,
2026-10-19), while the daemon's account is that group's only member (Rick,
2026-10-22). A service install keeps one file, `root:<daemon group>` `0640`
under `/etc/shekyl` `root:shekyl` `0750` (the packages' `tmpfiles.d`,
IG-Q64): written by root only, read by root
and the daemon. A per-account install keeps it owner-only `0600`. There is
no separate secrets file. The group's members are its member list plus
every account whose primary group it is; a file readable through a group
that holds anyone else is refused, naming that account, and a membership
that cannot be read completely refuses, naming why. The check runs at every
start and from the configuration check (`config-verify`, IG-Q59). Windows
is unchanged: its allowlist names principals.

The Unix rules read the mode bits. Those bits are the whole policy only
when the access-control list names nobody else. A POSIX named user or named
group, a Linux NFSv4 list, a macOS extended entry, or a FreeBSD list the
system does not call trivial, refuses on a secret file: once a named entry
exists the group-class bits are the mask, not the owning group. A list that
only restates the mode does not refuse, and a probe that cannot be read
refuses rather than passing, as an unreadable directory does.

On Windows the check is an **allowlist**: write is permitted only to SYSTEM,
Administrators, TrustedInstaller and the daemon's own account, and any other access-control
entry that grants write refuses, whatever it names (Authenticated Users,
INTERACTIVE, a user's SID, CREATOR OWNER, Everyone, Users). The installer
creates the directory with exactly that list. The read check for a secret
uses the same allowlist.

The checks above are the same in both run modes. A run-as-user daemon's
own account may write its file: whoever can write that account's files can
already run code as it. On Windows the machine-wide root is read only with
`service`; the daemon never creates it, and a root that is missing,
mis-owned (an owner other than Administrators or SYSTEM) or writable by
anyone outside Administrators, SYSTEM, TrustedInstaller and the service account refuses with
a typed code. That closes the pre-created-directory hole of §7 item 7.

### 2.5 Paths and secrets (DC-Q7, IG-13)

- Home comes from the passwd entry on Unix and the known-folder API on
  Windows, never from `HOME`, `XDG_*` or `%APPDATA%`. On Windows the
  run mode selects one root and every default path derives from it: the
  per-account `FOLDERID_LocalAppData` root for a run-as-user daemon, never
  the roaming profile, and `%ProgramData%\shekyl\` with `service`, created
  only by the installer (DC-Q17). Today it comes from
  `HOME`, with `/` when unset
  (`src/common/util.cpp` at `d26148535e` (lines 645–649)). An account
  with no home has no default paths, and the paths it needs are named on
  the command line (the shipped unit already passes both).
- A SOCKS proxy's username and password (`clearnet-socks-username` and
  `-password`, `tor-socks-username` and `-password`; DC-Q7) are carried
  on the dial as RFC 1929's sub-negotiation. They are given as a pair or
  refused: a half names the other half, either without its proxy names the
  proxy, and each is 1 to 255 bytes, the field RFC 1929 carries. They are
  file only (the grammar's secret kind), shown as `set` in the
  effective-configuration line, held as zeroized secrets in Rust, and
  never in the snapshot. The pair is bound to its proxy's address
  (`shekyl_socks::Proxy`), so it is presented there and nowhere else; the
  managed Tor takes none (its rows refuse a pair). The daemon sets no
  isolation key and dials onions only; personas live in the wallet's own
  Tor (PWD-E9). A proxy that refuses the pair, or wants authentication
  the node does not send, closes the dial as `ProxyUnavailable`, and a
  warning naming the two rows is logged at most once a minute. Live
  gate: `rust/shekyl-levin/tests/socks_credentials.rs`.
- The per-user runtime directory, when an owner needs one, comes from the
  platform's own interface (IG-Q14). This slice reads none; the socket
  directory of RT-W10 is RPC_CHANNEL's.
- On Linux, FreeBSD and macOS a run-as-user daemon's data and log
  defaults sit under the per-account root, the passwd home's `.shekyl`
  (IG-13), while the config file stays under `/etc/shekyl/`. The default
  data directory is `<root>/<network>` for every network, mainnet
  included, with the default log file inside it; an explicit `data-dir`
  is taken as given (DC-Q5). One
  Windows rule: the admin-membership split in
  lines 79 to 98 of `src/common/daemon_default_data_dir.cpp` at `d26148535e`
  is deleted with the file.
- The data-directory port suffix
  (lines 907 to 910 of `src/p2p/net_node.inl` at `ba61b2dcba`) is
  deleted: it was a silent path move standing in for a lock.
- SOCKS credentials are typed secrets: zeroized, shown in the
  effective-configuration line only as set (IG-6, IG-14), held in Rust,
  never in the snapshot, handed to the dialer with the endpoint: the
  section's pair becomes the proxy's RFC 1929 credential in `proxy_of`
  (`rust/shekyl-daemon/src/network.rs`), which `rust/shekyl-socks` speaks
  ([`rust/shekyl-socks/src/lib.rs:6-36`](../../rust/shekyl-socks/src/lib.rs)).

### 2.6 The network and the marker (DC-Q5)

The network selects one params row: the ports, the name (the default
data directory under the root, and the default log file's name), the seed list, and the network id
derived from genesis. FAKECHAIN conforms to production. Deleted outright:
the managed Tor skip (lines 617 and 719 of `src/p2p/net_node.inl` at `e8838b0095`), the database wipe on start
(lines 523 to 531 of `src/cryptonote_core/cryptonote_core.cpp` at `d26148535e`),
and `check_block_rate`'s regtest skip
(line 1628 of `src/cryptonote_core/cryptonote_core.cpp` at `d26148535e`).
A harness that wants a fresh chain uses a fresh `data-dir`.

The marker (IG-Q17, DC-Q15) is `shekyld.network` at the data directory's
root: TOML content holding `network` and `network-id`, under a name that is
not mistaken for operator configuration. It is written to a temporary file,
`fsync`ed, renamed into place, and the directory is `fsync`ed; it is read
only while the lock is held, so two starts cannot both find an empty
directory and both mark it. The cases:

- The directory holds no daemon store: the marker is written, recording the
  network name and the network id, before any store is created.
- It holds a marker for this network: start.
- It holds a marker for another network: refuse with a code naming both
  networks and the fix (a different `data-dir`, or the other network).
- It holds a marker for this network's name with a different network id:
  refuse with its own code. This is an earlier release's data after a
  regenesis, and the fix is a fresh `data-dir`.
- It holds a daemon store and no marker: refuse likewise. The directory is
  never marked after the fact.

"A daemon store" is a closed set the pre-flight reads at the implementation
pin. At `d26148535e` it is the LMDB environment
(`CRYPTONOTE_BLOCKCHAINDATA_FILENAME`,
`src/cryptonote_config.h` at `d26148535e` (line 215)) and the
peer-state file (`P2P_NET_DATA_FILENAME`,
`src/cryptonote_config.h` at `d26148535e` (line 217)); the Rust
chain store joins it when the daemon opens one. The managed Tor's data
directory is not a store. DC-F1, the check of a store's block 0 against the
network, stays the chain-store lane's and does not block this cutover.

### 2.7 Runtime changes (IG-12, DC-Q16, `RPC_CHANNEL.md` §6.4)

Before the cutover every runtime change was forwarded to the C++ JSON
handlers through one dispatch
(lines 82 to 91 and 389 to 395 of
`rust/shekyl-daemon-rpc/src/handlers/json.rs` at `09402ea19`), one
endpoint per knob. After the cutover there are two JSON-RPC methods,
`option_set` and `option_show` (RT-O23), served natively by
`shekyl-daemon-rpc` through an options handle the composition root
supplies, with no FFI (RT-O26):

- **`option_set`** takes a list of name and value pairs, each value text in
  the grammar's syntax. The table's own parser and constructor build every
  value first, exactly as at startup, and the set applies all or nothing:
  one refusal refuses the request and every refusal in it is reported. A
  duplicate name, an unknown name and an empty list are refused. It accepts
  only a row marked runtime (`p2p-upload-max`, `p2p-download-max`,
  `log-level`, `log-category`) and refuses any other
  with the startup-only code. It is in the `node` grant (RT-O24): its row
  in the method table holds `node`
  ([`rust/shekyl-rpc-types/src/wire/mod.rs`](../../rust/shekyl-rpc-types/src/wire/mod.rs)),
  so the view listener refuses it. It never writes the config file.
- **Build, then apply: all or nothing under one lock** (Rick, 2026-10-14).
  No runtime row's validity depends on its owner's live state, so every
  refusal is its constructor's. A set runs two steps under its one lock:
  1. **build**: every value through its constructor;
  2. **apply**: each owner takes the built value and cannot fail.

  Every refusal is reported before anything is applied, so the set is all
  or nothing. The startup parse runs the same constructors: one rule on
  both surfaces (IG-12). The logging owner's apply does not meet step 2 yet:
  its filter is swapped through a reload handle whose `reload` returns a
  `Result`, reachable only through the FFI module
  (`rust/shekyl-logging/src/ffi.rs` at `d26148535e` (line 639)).
  The cutover gives `shekyl-logging` a Rust interface that holds the
  handle for the life of the process and cannot fail.
- **What a change does to traffic already running.** A rate limit takes
  effect on the next transfer and never aborts one in flight.
- **Defaults are values.** Every runtime row's default can be written back:
  a rate takes `unlimited`, and `log-category` takes `none` for no
  per-category overrides. An empty category list never
  means logging off; the inherited reading
  ([`rust/shekyl-logging/src/filter.rs:155-162`](../../rust/shekyl-logging/src/filter.rs))
  goes.
- **`option_show`** takes an optional list of names and returns each row
  the caller may see, in table order, with its name, source (`default`,
  `file`, `cli`, `runtime`) and whether it is runtime. A value row carries
  `value`, text or null; a secret row carries no value, only `secret: true`
  and `set`. The text it prints round-trips through `option_set`, held by a
  property test. It is served to `health`, and each row is present only
  under the grant the row names: `health`, `status`, `peers` or `config`,
  default `config` (RT-O24). The four runtime rows are `status`; rows that
  link the operator or describe the host stay `config`, which only the
  `admin` preset carries. Until RT-W10, `Disclosure`
  ([`rust/shekyl-daemon-rpc/src/info.rs:70`](../../rust/shekyl-daemon-rpc/src/info.rs))
  gains a `config` axis, set in `FULL` and clear in `VIEW`.
- **Errors** carry the IG-11 diagnostics in the JSON-RPC error's `data`
  member under one new code, with a `CORE_RPC_VERSION` bump (RT-O25).
- **Concurrency and audit.** One lock covers a whole set, and show reads
  under it. Each applied set writes one audit line: the caller, each row,
  its old and new value. A table gate holds that no row is both runtime
  and secret (RT-O27).
- **`mine start` and `mine stop`** build `mine-threads` through its
  constructor and act on the running node. `mine-address` is the config
  row, not an argument of `mine start`. `mine = on`
  (IG-Q21's 2026-11-02 amendment) is the row that starts the miner at
  open, and a restart returns to the configuration.

The live value belongs to its owner. Deleted with their handlers and
callers: `/set_limit`, `/in_peers`, `/out_peers`, `/set_log_level`,
`/set_log_categories` and `/get_limit`. `/in_peers` and `/out_peers` set
options this cutover deletes, so nothing replaces them; `option_set`
replaces the other setters, and `option_show` replaces `/get_limit`, which
leaves RK-8 instead of being ported (§4.2). `/pop_blocks` is not
this cutover's: it is an armed test lever behind RT-W10's start switch
(RT-O9.2; DC-F14).

### 2.8 The clearnet public address (DC-Q10)

`clearnet-advertise` (`INPUT_GRAMMAR.md` §5) is read by the peer lists at
construction and given to the same own-address entry the onion uses
(`Dialer::set_own_addresses`, `rust/shekyl-dialer/src/owner/mod.rs`, called
from `shekyl-p2p`'s `network.rs`; line 408 of `rust/shekyl-ffi/src/dialer_ffi.rs` at `e8838b0095`
until the p2p remnant cutover, 2026-11-05), so both connectors obey one
rule. Unset, clearnet stays dial-only, as it is today,
and the posture line says so.

### 2.9 The C++ snapshot — DELETED 2026-11-05 (the p2p remnant cutover)

**DELETED 2026-11-05.** The snapshot's two readers (core and the p2p
server) are deleted with the C++ host (`P2P_3_REMNANT_CUTOVER_BRIEF.md`
§3), so there is no structure, no `daemon_snapshot_ffi.rs`, and no
`check_snapshot_readers.py` (rule 47: a gate whose subject vanished goes
with it). The network and the offline posture reach the Rust node and
`shekyl-p2p` as typed configuration. The text below is the design as
built for the Rust-binary PR (DC-Q19), kept as the record.

One read-only structure, filled once by Rust before the C++ remnant is
constructed, holding exactly the values whose reader is still C++. The
lane-owned knobs are not in it: under IG-Q4 they are not ported, and the
C++ keeps today's defaults as constants until their lanes decide. Chain
sync's four are rejected rows (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q12), not an open lane decision: they
stay out of the snapshot, and the C++ keeps today's constants until the
cutover replaces their callers.

| Field | Reader (verified at the Rust-binary PR, DC-F25; `data_dir` deleted 2026-11-02) | From |
| --- | --- | --- |
| the network | core (`cryptonote_core.cpp`), the p2p server (`net_node.inl`) | `network` |
| offline, derived from both connectors being off | the p2p server (`src/p2p/net_node.inl`) | `clearnet`, `tor` (IG-Q3) |

**Two fields** (the three console fields left with the C++ console, 2026-11-03). **The gate compares the
structure against its readers, not against a number:**
`scripts/ci/check_snapshot_readers.py` finds a read of every member under
`src/` through a variable of the snapshot's type, holds the two pinned
counts (`SNAPSHOT_FIELDS`, `SHEKYL_DAEMON_SNAPSHOT_FIELDS`) and the two
member lists to the structure, and fails on a member with no reader; it
has no exemption table. A reader that moves into Rust therefore fails the
gate until its field is deleted. The resolved data directory is not a
field: the chain is the Rust store and core opens no LMDB environment.
`dev-sync` is not a field: its reader is chain sync's owner, which reads
the row from the configuration (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-5). The
advertised address has no C++ reader and is not a field.

**Where it is defined.** The snapshot's structures, its field count and
the parse export the C++ test binaries and `shekyl-blockchain-import`
construct core from (`shekyl_daemon_snapshot_parse` / `_free`, through
`shekyl_daemon_config::load`, the one parse the start also runs; rule 126
B2) are `rust/shekyl-ffi/src/daemon_snapshot_ffi.rs`, in the ordinary
library. A binary that only constructs core from a snapshot links
`libshekyl_ffi.a`, the one Rust archive a C++ binary links since the
daemon image's retirement (DC-F26), and that archive imports no symbol a
C++ archive defines (DC-F30), so a linker that keeps unreferenced
sections, MinGW's, links those binaries too. `shekyl-daemon`
builds the start's snapshot from the same `SnapshotData`; its one C
export is `shekyl_daemon_request_stop`, the remnant's way to ask for a
stop. The entry ABI (`shekyl_daemon_main`, `ShekylDaemonEntry`) went with
the C++ `main` (DC-Q19).

The relay's identity and the descriptors reserved for the inbound ceiling
are read inside Rust (the zone the remnant opens, and the seam bind). They
are one preparation the Rust `main()` installs before `run`, not snapshot
fields. The RPC reads offline from the same fact the snapshot carries for
C++, at its configure, so a peer-list answer is offline before any dialer
call.

### 2.10 The notify runner (DC-Q14)

A Rust runner owns the three commands. **UPDATE 2026-11-05:** the pushers
are Rust's or absent. `notify-block` is pushed from the chain's tip watch
(`shekyl_node::Node::tips`); `notify-reorg` and `notify-block-rate` have no
pusher, because the C++ event sites named below never called the exports
and are deleted with the C++ host — the row for them is in
`docs/FOLLOWUPS.md` (the notify runner's pushers). *Records-was:* each C++
event site pushes the event's facts through one FFI call per kind (a new
block: height and hash;
a reorganization: split height, new height, blocks added, blocks removed;
a block-rate warning: the window in seconds, the observed and the expected
counts). The push hands the facts to the runner and returns: it never
blocks the chain path. The runner:

- runs the row's argument array with its `{name}` placeholders filled
  (IG-Q5), with no shell;
- clears the environment, the rule the Tor launcher already follows
  ([`rust/shekyl-tor-control-client/src/control/actor.rs:883`](../../rust/shekyl-tor-control-client/src/control/actor.rs));
- gives the child a null standard input and no inherited descriptors:
  on Unix its `pre_exec` marks every descriptor from 3 up close-on-exec
  (`shekyl-tor-control-client`'s `inherit`) — *records-was:* because C++
  in the same process opened sockets and files without that flag; since
  the p2p remnant cutover (2026-11-05) the process has no C++, and the
  marking stays as the gate's subject rather than a premise; the managed Tor's
  launch does the same and then clears its control end alone. Marking,
  not closing, keeps the channel std uses to report a failed `exec`. The
  gate is `scripts/ci/check_spawn_children_inherit_stdio_only.py`;
- reaps its own children and never changes a process-wide signal
  disposition (DC-F12);
- keeps at most one command in flight per kind; an event that arrives
  while one runs is coalesced or dropped, and each drop is counted in a log
  line. Today every event spawns without bound.

---

## 3. The typed configuration, by section

Each section is what its Rust owner needs, designed for that owner. Names,
kinds and defaults are `INPUT_GRAMMAR.md` §5's and are not restated. The
"Replaces" column names the C++ options §4 deletes.

| Section | Owner | Holds | Replaces |
| --- | --- | --- | --- |
| paths | `shekyl-daemon-config` (lock, marker); core through the snapshot | the run mode (`service`, DC-Q17), the resolved data directory and log file, and their sources | `data-dir`, `log-file`, `config-file`, `os-version` (folded into `version`) |
| logging | `shekyl-logging` | the level, the per-category levels, the disk budget for the live file and its archives (IG-Q19) | `log-level`, `max-log-file-size`, `max-log-files` |
| network | `shekyl-daemon-config`, read by every owner | the network and its params row | `testnet`, `stagenet`, `regtest` |
| clearnet connector | the zone host and the dialer | the posture: `Off`, or `On` with listen endpoints, an optional SOCKS proxy with its RFC 1929 pair (§2.5), and the advertised endpoints | `p2p-bind-ip`, `p2p-bind-ipv6-address`, `p2p-bind-port`, `p2p-bind-port-ipv6`, `p2p-use-ipv6`, `p2p-ignore-ipv4`, `p2p-external-port`, `proxy`, and `offline` with the Tor connector |
| Tor connector | `shekyl-tor` and the zone host | the posture: `Off`, `Managed` with the Tor binary's path, or `Operator` with a SOCKS proxy and its RFC 1929 pair (§2.5) and an optional onion with its local listen endpoint | `no-ephemeral-tor`, `tx-proxy`, `anonymous-inbound`, `SHEKYL_TOR_BINARY` (environment) |
| p2p policy | the dialer and the peer lists | the operator's peers, the closed-network declaration (absent or non-empty, DC-F11), the local-range override, early disclosure, the ban file's entries, the two rate bounds | `add-peer`, `seed-node`, `add-exclusive-node`, `allow-local-ip`, `p2p-disclose-early` (PR-3), `ban-list`, `in-peers`, `limit-rate-up`, `limit-rate-down`, `limit-rate`, `out-peers`, `tos-flag`, `no-igd`, `igd` |
| rpc | `shekyl-daemon-rpc` | the admin and view listener sets, the origin list, the connection cap | `rpc-bind-ip`, `rpc-bind-ipv6-address`, `rpc-use-ipv6`, `rpc-bind-port`, `rpc-restricted-bind-ip`, `rpc-restricted-bind-ipv6-address`, `rpc-restricted-bind-port`, `restricted-rpc`, `rpc-access-control-origins`, `rpc-max-connections`, `rpc-max-connections-per-public-ip`, `rpc-max-connections-per-private-ip`, `rpc-response-soft-limit`, `disable-rpc-ban` |
| notify | the Rust runner (DC-Q14) | three commands, each an argument array with its named placeholders | `block-notify`, `reorg-notify`, `block-rate-notify` |
| mine | the miner, through the snapshot | the address and the thread count | `start-mining`, `mining-threads`, the five `bg-mining-*` |
| dev | each lever's owner | the levers of `INPUT_GRAMMAR.md` §5, each accepted only on the networks its row names, never on mainnet (IG-8) | `fixed-difficulty`, `no-sync`, `clearnet-transport-encrypt`, `carrier-development`, the four environment levers |
| session | `shekyl-daemon` | whether this start only checks the configuration (`config-verify`) | `non-interactive`, `daemon_command` (deleted with the console, 2026-11-03) |

In no section, because nothing is configured: `keep-fakechain` (no wipe),
`max-concurrency` (IG-Q7), the three test levers, `show-time-stats`.
Lane-owned and not ported (IG-Q4): `db-salvage`, `keep-alt-blocks`,
`pad-transactions`. `db-sync-mode` is decided: no knob. The Rust store's
durability is a constant, `shekyl_chain_store::store::DURABILITY`
(`Immediate`: an fsync per commit, DRS-D9; the DRS lane; Rick, 2026-10-26),
and the node logs it at open; no sync turns the fsync off. Chain sync's four (`prep-blocks-threads`,
`block-sync-size`, `span-limit`, `block-download-max-size`) are rejected rows,
refused with CS-Q12's reason (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q12, Rick
2026-10-18). `txpool-weight-max` is a rejected row, refused because the
pool's cap derives from the chain (CEN-M10: `REFERENCE_BLOCK_MAX_AGE` blocks
at the block weight limit; `DRS_E5_POOL_ALT_PRUNE.md`, `INPUT_GRAMMAR.md`
IG-Q11).

---

## 4. What is deleted

### 4.1 The C++ options (82 registered in `shekyld`)

Every row's disposition is `INPUT_GRAMMAR.md` §5's; the C++ declaration is
deleted in every case.

| File | Sites | Options |
| --- | --- | --- |
| lines 102 to 120 of `src/daemon/main.cpp` at `d26148535e`, declared in lines 38 to 141 of `src/daemon/command_line_args.h` at `d26148535e` and `src/common/command_line.cpp` at `d26148535e` (lines 58–59) | 13 | `help`, `version`, `os-version`, `config-file`, `log-file`, `log-level`, `max-log-file-size`, `max-log-files`, `max-concurrency`, `proxy`, `non-interactive`, `daemon_command`, `carrier-development` |
| lines 237 to 260 of `src/cryptonote_core/cryptonote_core.cpp` at `d26148535e`, declared [`:74-188`](../../src/cryptonote_core/cryptonote_core.cpp) | 20 | `data-dir`, `testnet`, `stagenet`, `regtest`, `keep-fakechain`, `fixed-difficulty`, `prep-blocks-threads`, `show-time-stats`, `block-sync-size`, `test-drop-download`, `test-drop-download-height`, `test-dbg-lock-sleep`, `offline`, `block-download-max-size`, `span-limit`, `max-txpool-weight`, `block-notify`, `reorg-notify`, `block-rate-notify`, `keep-alt-blocks` |
| `src/cryptonote_basic/miner.cpp`, declared `:92-98` | 7 | `start-mining`, `mining-threads`, `bg-mining-enable`, `bg-mining-ignore-battery`, `bg-mining-min-idle-interval`, `bg-mining-idle-threshold`, `bg-mining-miner-target` |
| `src/blockchain_db/blockchain_db.cpp` | 2 | `db-sync-mode`, `db-salvage` |
| lines 105 to 133 of `src/p2p/net_node.inl` at `e8838b0095`, declared lines 87 to 153 of `src/p2p/net_node.cpp` at `d26148535e` | 26 | `p2p-bind-ip`, `p2p-bind-ipv6-address`, `p2p-bind-port`, `p2p-bind-port-ipv6`, `p2p-use-ipv6`, `p2p-ignore-ipv4`, `p2p-external-port`, `allow-local-ip`, `add-peer`, `add-priority-node` and `seed-node` (both gone on PR-3), `add-exclusive-node`, `tx-proxy`, `anonymous-inbound`, `no-ephemeral-tor`, `ban-list`, `no-sync`, `no-igd`, `igd`, `out-peers`, `in-peers`, `tos-flag`, `limit-rate-up`, `limit-rate-down`, `limit-rate`, `pad-transactions`, `clearnet-transport-encrypt`; and PR-3's `p2p-disclose-early` (`arg_p2p_disclose_early`, `src/p2p/net_node.cpp` line 131 at `d26148535e` at `fce0a2fa`) |
| lines 116 to 122 of `src/rpc/rpc_args.cpp` at `d26148535e`, declared at 91 to 105 (the file is deleted by commit (c)) | 7 registered of 15 | `rpc-bind-ip`, `rpc-bind-ipv6-address`, `rpc-restricted-bind-ip`, `rpc-restricted-bind-ipv6-address`, `rpc-use-ipv6`, `rpc-access-control-origins`, `disable-rpc-ban`; and the eight TLS and login descriptors registered for nothing (DC-F6) |
| [`src/rpc/core_rpc_server.cpp`](../../src/rpc/core_rpc_server.cpp), declared [`:1402-1450`](../../src/rpc/core_rpc_server.cpp) | 7 | `rpc-bind-port`, `rpc-restricted-bind-port`, `restricted-rpc`, `rpc-max-connections-per-public-ip`, `rpc-max-connections-per-private-ip`, `rpc-max-connections`, `rpc-response-soft-limit` |

### 4.2 Deletion rows

Every row is an `rg -n -e … <paths>` whose count is observed non-zero at
the base and zero after (rule 47). A literal pipe in a pattern is `\|`.

| Deleted | Before | After |
| --- | --- | --- |
| every `add_arg` in daemon-linked code | `rg -n -e 'command_line::add_arg' src/daemon src/cryptonote_core src/p2p src/rpc src/cryptonote_basic src/blockchain_db` → more than 80 | 0 (`src/common/command_line.{h,cpp}` stays for the utilities until IG Part B) |
| every `arg_descriptor` there | `rg -n -e 'arg_descriptor<' src/daemon src/cryptonote_core src/p2p src/rpc src/cryptonote_basic src/blockchain_db` → more than 0 | 0 |
| the map reads | `rg -n -F -e 'get_arg(vm' -e 'has_arg(vm' -e 'is_arg_defaulted(vm' src/daemon src/cryptonote_core src/p2p src/rpc src/cryptonote_basic src/blockchain_db src/cryptonote_protocol` → more than 90 | 0 |
| `variables_map` and `program_options` in `shekyld` | `rg -n -e 'variables_map' -e 'program_options' src/daemon src/cryptonote_core src/p2p src/rpc src/cryptonote_basic src/blockchain_db src/cryptonote_protocol` → more than 0; `rg -n -e 'Boost_PROGRAM_OPTIONS_LIBRARY' src/daemon/CMakeLists.txt` → 1 | 0 and 0 |
| `src/daemon/command_line_args.h`, `src/common/removed_flags.{h,cpp}`, `src/rpc/rpc_args.{h,cpp}`, `src/common/daemon_default_data_dir.{h,cpp}` | files exist; `removed_flags.cpp` still sends Windows operators to Task Scheduler (lines 158 to 162 of `src/common/removed_flags.cpp` at `d26148535e`), which RT-16 rejects; `daemon_default_data_dir.cpp` infers the mode from the account's elevation, which RT-16 forbids | `rg -n -e 'removed_flags' -e 'rpc_args' -e 'daemon_default_data_dir' -e 'command_line_args' src tests` → 0 |
| the RPC start's configuration and the C++ listener loop (§2.3) | `shekyl_daemon_rpc_start` has nine parameters; `rg -n -e 'rpc_instance' -e 'rust_rpc_handles' src/daemon` → more than 0 | one parameter, the core handle; 0 |
| the zone host's C++-supplied values (Rick's review, item 3) | `shekyl_zone_listen_clearnet` takes the bind values, the SOCKS host and port, the encrypt flag, the network id and the ceiling (lines 452 to 464 of `rust/shekyl-ffi/src/zone_ffi.rs` at `e8838b0095`); the ceiling is computed in C++ (`transport_ceiling`, `src/p2p/net_node.h` line 456 and `src/p2p/net_node.inl` lines 832, 968 and 997 at `d26148535e`); the spans are already Rust's (the transport layer's `spans.rs` on PR-3) | the zone host reads its sections, the network id comes from the network row, the ceiling from Rust's own resolver; `rg -n -e 'transport_ceiling' -e 'm_network_id' src/p2p` → 0 |
| every other configuration push | `rg -n -e shekyl_zone_set_connector_cap -e shekyl_zone_clear_connector_cap -e shekyl_link_set_up -e shekyl_link_set_down src rust/shekyl-ffi/src src/shekyl/shekyl_ffi.h` → more than 6; `shekyl_log_init_file`, `shekyl_log_set_level`, `shekyl_log_set_categories` called from `contrib/epee/src/mlog.cpp` at `ac3836de90` (line 215), `mlog.cpp` at `ac3836de90` (line 306), `mlog.cpp` at `ac3836de90` (line 338); `shekyl_daemon_tor_start`'s data-directory parameter (lines 761 to 763 of `src/p2p/net_node.inl` at `e8838b0095`) | the pushes gone; the managed Tor reads the paths section; `mlog_configure` shrinks to installing the tracing forwarder |
| PR-3's pushes | `rg -n -e shekyl_dialer_set_out_peers -e shekyl_peerlist_allow_local_ip -e shekyl_peerlist_admit_operator -e shekyl_peerlist_disclose_early -e shekyl_dialer_set_exclusive -e shekyl_dialer_open_address_file -e note_own_address -e admit_operator_peer src rust/shekyl-ffi src/shekyl/shekyl_ffi.h` → more than 8 (lines 351, 464, 489, 511 and 538 of `rust/shekyl-ffi/src/dialer_ffi.rs` and line 68 of `rust/shekyl-ffi/src/peerlist_ffi.rs`, at `e8838b0095`) | 0; `shekyl_peerlist_set_own_address` survives only as the peer lists' own entry, called by `shekyl-tor` and by the configuration, never by C++ |
| the reverse pulls | `rg -n -e shekyl_p2p_default_out_peers -e shekyl_relay_zone_min_provisioned_out_peers -e shekyl_dialer_out_target src` → more than 3 | 0 |
| UPnP | `rg -n -i -e 'upnp' -e 'm_igd' -e 'igd_t' src/p2p` → more than 40 (lines 227 to 231 and 383 to 390 of `src/p2p/net_node.h`; lines 66 to 68, 1013 to 1019, 1275 and 2096 to 2098 of `src/p2p/net_node.inl`; at `e8838b0095`) | 0 |
| miniupnpc | `rg -n -i -e 'miniupnp' -e 'UPNP' CMakeLists.txt external/CMakeLists.txt cmake/FindMiniupnpc.cmake .gitmodules contrib/brew/Brewfile .github/workflows src/p2p/CMakeLists.txt` → more than 15 ([`CMakeLists.txt:490`](https://github.com/Shekyl-Foundation/shekyl-core/blob/842d36361c/CMakeLists.txt), [`external/CMakeLists.txt:32-51`](https://github.com/Shekyl-Foundation/shekyl-core/blob/842d36361c/external/CMakeLists.txt)) | 0; the submodule leaves `.gitmodules` and the tree; the note at [`scripts/ci/check_doc_claims.py:694`](../../scripts/ci/check_doc_claims.py) is updated |
| `out-peers` and its runtime surface | `rg -n -e 'out_peers' -e 'OUT_PEERS' -e 'change_max_out_public_peers' -e 'get_max_out_public_peers' src rust/shekyl-daemon-rpc/src` → more than 20 ([`src/rpc/core_rpc_server.cpp`](../../src/rpc/core_rpc_server.cpp), `src/daemon/command_server.cpp` at `676be4b227` (lines 211–213), [`rust/shekyl-daemon-rpc/src/server.rs:340`](../../rust/shekyl-daemon-rpc/src/server.rs)) | 0 |
| the inbound cap and every text that names it (§1.1, the inbound-cap ruling) | `rg -n -e 'in_peers' -e 'in-peers' -e 'change_max_in_public_peers' -e 'get_max_in_public_peers' -e 'm_inbound_cap_explicit' src rust tests` → more than 90 (lines 1700 to 1711 of `src/p2p/net_node.inl` at `d26148535e`, lines 1970 to 1999 at `d26148535e`, the console word at `src/daemon/command_server.cpp` at `676be4b227` (line 217), and the five unbounded-case warnings at lines 1825 to 1853 of `src/p2p/net_node.inl` at `d26148535e`) | 0; the safety bound stays, and its warnings say that inbound is unbounded and why, naming nothing the operator can set; `InboundCeiling::resolve`'s `reserved` no longer counts explicit inbound caps, since no zone has one; the C++ tests that pin `--in-peers 0` suppressing the address announcement (lines 1768 to 1774 of `tests/unit_tests/node_server.cpp` at `d26148535e`) are replaced by the same assertion under `clearnet-listen none` |
| the per-knob runtime endpoints, their callers and the console words (§2.7, `RPC_CHANNEL.md` §6.4) | `rg -n -e '"/set_limit"' -e '"/in_peers"' -e '"/set_log_level"' -e '"/set_log_categories"' -e '"/get_limit"' rust/shekyl-daemon-rpc/src/server.rs` → more than 5 ([`rust/shekyl-daemon-rpc/src/server.rs:276`](../../rust/shekyl-daemon-rpc/src/server.rs), [`:318-345`](../../rust/shekyl-daemon-rpc/src/server.rs)); the callers of `/get_limit`: the Rust console's `print_net_stats` (`rust/shekyl-daemon-rpc/src/console/mod.rs` at `efaaa1bf78` (lines 1121–1166)), the Python framework ([`utils/python-rpc/framework/daemon.py:433-436`](../../utils/python-rpc/framework/daemon.py)), the C++ client test (`tests/unit_tests/daemon_rpc_client.cpp` at `676be4b227` (lines 107–110)), and the regtest check of `print_net_stats` | 0; `option_set` and `option_show` in their place, the callers moved to them; `/get_limit` leaves RK-8 (replaced, not ported). `/pop_blocks` stays and moves behind RT-W10's armed switch (RT-O9.2) |
| the `,N` suffixes | `rg -n -e 'get_max_connections' -e 'max_connections' src/p2p/net_node.cpp src/p2p/net_node.h` → more than 8 | 0 |
| `disable-rpc-ban` and the RPC server's dead scorer | `rg -n -e 'disable_rpc_ban' -e 'core_rpc_server::add_host_fail' -e 'RPC_IP_FAILS_BEFORE_BLOCK' src` → more than 5 ([`src/rpc/core_rpc_server.cpp`](../../src/rpc/core_rpc_server.cpp); the shared context is unblockable, [`src/rpc/core_rpc_ffi.cpp`](../../src/rpc/core_rpc_ffi.cpp)) | 0; `node_server::add_host_fail` (line 395 of `src/p2p/net_node.inl` at `e8838b0095`) was the P2P function and stayed until the host left in PR #1272 |
| the test and debug levers | `rg -n -e 'test_drop_download' -e 'g_test_dbg_lock_sleep' -e 'show_time_stats' src contrib/epee/include/syncobj.h` → more than 10 | 0 |
| background mining's options and runtime arguments | `rg -n -e 'do_background_mining' -e 'ignore_battery' -e 'bg_mining' src` → more than 10 | 0 for the options and the `start_mining` arguments; the miner's background thread deleted in this PR |
| the network booleans and `keep-fakechain` | `rg -n -e 'arg_testnet_on' -e 'arg_stagenet_on' -e 'arg_regtest_on' -e 'keep_fakechain' src` → more than 20 | 0 in daemon-linked code; the utilities' copies are re-homed (§9) |
| the three regtest arms | the FAKECHAIN tests at lines 617 and 719 of `src/p2p/net_node.inl` at `e8838b0095`, line 523 of `src/cryptonote_core/cryptonote_core.cpp` at `d26148535e`, [`:1628`](../../src/cryptonote_core/cryptonote_core.cpp) | gone; [`:484`](../../src/cryptonote_core/cryptonote_core.cpp) (the `/fake` subdirectory) becomes the params row; [`:631`](../../src/cryptonote_core/cryptonote_core.cpp) (the pool's flag) is the pool lane's and is listed, not deleted |
| the data-directory port suffix | `rg -n -F -e 'm_config_folder + "/" + public_zone.m_port' src/p2p/net_node.inl` → 1 | 0 |
| `Blockchain::m_offline` and its parameter | `src/cryptonote_core/blockchain.cpp`, `src/cryptonote_core/blockchain.h` | 0 |
| the undefined `extern nodetool::arg_offline` | line 507 of `src/p2p/net_node.h` at `d26148535e` | 0 |
| `m_require_ipv4` | `rg -n -e 'm_require_ipv4' src` → 2 | 0 |
| the environment levers | `rg -n -F -e 'getenv("SHEKYL_' src/cryptonote_core/blockchain.cpp` → 2; `rg -n -F -e 'env::var("SEEDHASH_' rust/shekyl-ffi/src/pow_randomx_ffi.rs` → 4; `rg -n -F -e 'getenv("RPC_LOGIN")' src/rpc` → 1; `rg -n -e 'SHEKYL_TOR_BINARY' rust docs/COMPILING_DEBUGGING_TESTING.md` → 8, read once at [`rust/shekyl-tor-control-client/src/binary.rs:491`](../../rust/shekyl-tor-control-client/src/binary.rs) | 0; the four `dev-` levers replace them, and Rust arms the schedules from its section; `tor-file` replaces the Tor override, and `discover_and_verify` keeps only its two discovered tiers |
| the carrier global | `rg -n -e 'set_carrier_development' src` → more than 2 | 0; the relay read `dev-relay-cover` until 2026-12-31, when the carrier was deleted and the name became a REJECTED row |
| `tools::set_max_concurrency` from the daemon | the two lines of `main.cpp` at `d26148535e`, recorded in the audit §2 | gone with `main.cpp`'s parse (commit (b)) |
| the C++ notify path and its process-wide `SIGCHLD` change (DC-F12) | line 52 of `src/common/notify.cpp` at `d26148535e` splits a command string on whitespace; line 124 of `src/common/spawn.cpp` at `d26148535e` sets `SIGCHLD` to ignored for the whole process; the daemon is their only user (line 53 of `src/cryptonote_core/cryptonote_core.cpp` at `e8838b0095`, and `src/cryptonote_core/blockchain.cpp`, included `notify.h`), with `tests/unit_tests/notify.cpp` | `src/common/notify.{h,cpp}`, `src/common/spawn.{h,cpp}` and `tests/unit_tests/notify.cpp` deleted with their CMake entries; `rg -n -e 'tools::Notify' -e 'tools::spawn' -e 'SIGCHLD' src tests` → 0 (the runner is Rust's, DC-Q14, and tests itself) |
| the C++ signal owner and orchestration (DC-Q13) | line 272 of `src/daemon/daemon.cpp` at `e8838b0095` installed `tools::signal_handler`, whose Windows handler stopped only on Ctrl-C and Ctrl-Break (lines 193 to 201 of `src/common/util.h` at `e8838b0095`, DC-F13); `Daemon::run`, `t_internals` and `main.cpp`'s body orchestrate the start | `rg -n -e 'signal_handler::install' src/daemon` → 0; the orchestration replaced by the remnant's `run(snapshot)` and `stop()`; `main.cpp` is one call |
| `utils/conf/shekyld.conf` | the file exists; cited at [`docs/USER_GUIDE.md:131-133`](../USER_GUIDE.md) | gone |
| `scripts/ci/check_carrier_flag_hidden.sh` | exists | replaced by a table test that `dev-relay-cover` is hidden and refused on mainnet; that test deleted 2026-12-31 with the flag, whose name is REJECTED |
| C++ tests of the deleted mechanism | lines 54 to 120 of `tests/unit_tests/command_line.cpp` at `d26148535e`, `tests/unit_tests/rpc_args_daemon_surface.cpp` | deleted; `IsYes` stays |
| C++ tests that build a `variables_map` | `rg -n -e 'variables_map' tests/unit_tests/node_server.cpp tests/core_tests/chaingen.h tests/core_tests/chaingen_main.cpp tests/unit_tests/sync_orphan_arm.cpp tests/unit_tests/main.cpp tests/performance_tests/main.cpp` → more than 10 | 0; they construct the remnant from a snapshot built by the real Rust parse of a test argument list (rule 126 B2) |
| the disclose-early rename's acceptance (IG-Q20) | `rg -n -e 'small_network' -e 'SmallNetwork' -e 'SMALL_NETWORK' -e 'small-network' src rust` → 0 at `d26148535e` | no match in `src` or `rust`, the grammar's acceptance (`INPUT_GRAMMAR.md` IG-Q20) |

The Rust-binary PR (#1254, DC-Q19…DC-Q24) adds these rows. "Before" is
observed at that PR's base, `814899581c`.

| Deleted | Before | After |
| --- | --- | --- |
| the C++ `main` and the entry ABI (DC-Q19, DC-F15, DC-F16) | `src/daemon/main.cpp` exists; `rg -n -e 'ShekylDaemonEntry' -e 'shekyl_daemon_main' -e 'from_process_entry' src rust scripts` → 50 | the file gone; 0, save `scripts/ci/ffi_layout_gate.cpp`'s record of the gate's own history, dated |
| the daemon image (DC-F26) | `rust/shekyl-daemon-image` exists; `rg -n -e 'SHEKYL_RUST_IMAGE_DAEMON' cmake src` → 4 | the crate gone, `shard_view.rs` in `rust/shekyld`; 0 |
| the remnant's start chores (DC-Q22, DC-F18, DC-F19) | `rg -n -e 'on_startup' -e 'create_directories_if_necessary' -e 'install_tracing_forwarder' -e 'PR_SET_DUMPABLE' src/daemon` → 4 | 0; the forwarder is installed by `shekyl_daemon::run` and the hardening by `shekyl_ffi::platform::harden_process` |
| the snapshot fields with no C++ reader (DC-Q19's deletion list, DC-F25) | `rg -n -e 'fixed_difficulty' -e 'txpool_weight_max' -e 'mine_threads' -e 'ShekylMineAddress' -e 'data_dir' src/shekyl/shekyl_ffi.h rust/shekyl-ffi/src/daemon_snapshot_ffi.rs` → 29 | 2, both the utilities' `shekyl_daemon_data_dir_default` export, not the snapshot; five fields, and `check_snapshot_readers.py` holds the structure to its readers with no exemption table |
| `/GS-` (DC-Q24, DC-F22) | `rg -n -F -e '/GS-' CMakeLists.txt` → 1, in the MSVC definitions | 1, the comment that records why it is absent |
| `SHEKYL_PROTOCOL_VERSION` (DC-Q20, DC-F24) | `rg -n -e 'SHEKYL_PROTOCOL_VERSION' src` → 3 | 0; `shekyl_version::PROTOCOL_VERSION` |
| the `__cxa_throw` hook (DC-Q22, DC-F27; DC-Q19's deletion list) | `stack_trace.cpp` is in `common_sources` (`src/common/CMakeLists.txt:45`), so every non-STATIC build of every binary that links `common` carries the hook; `enable_stack_trace` and `FindLibunwind.cmake` exist | `rg -n -i -e 'stack_trace' -e 'libunwind' src cmake CMakeLists.txt tests` → 0; `nm shekyld` shows `U __cxa_throw` and no `log_stack_trace` |
| the orphaned C export and the dead crash hook (DC-Q19's deletion list, DC-F19, DC-F27) | `rg -n -e 'shekyl_log_install_tracing_forwarder' src rust tests` → 19; `rg -n -e 'setup_crash_dump' src` → 4 | 0 and 0; `shekyl_logging::install_tracing_forwarder` is the one install, called by `shekyl_daemon::run` |

---

## 5. Ripples

### 5.1 Launchers, re-censused at `d26148535e`

Every launcher moves to the grammar's names in the cutover. Under DC-Q5 a
regtest daemon that is not offline runs the managed Tor, and nothing wipes
a chain.

| Launcher | What changes beyond spelling | Regtest, not offline |
| --- | --- | --- |
| [`contrib/packaging/linux/shekyld@.service`](../../contrib/packaging/linux/shekyld@.service) (then `shekyld.service:12`) | drops `--non-interactive` (no console unless asked, IG-Q8) | — |
| [`utils/fleet/skl-node@.service:35`](../../utils/fleet/skl-node@.service) and its siblings; [`utils/fleet/gen_host_configs.sh:69-88`](../../utils/fleet/gen_host_configs.sh) | the generated files become TOML; `--network` moves to the unit's command line; the UPnP key goes | — |
| [`rust/shekyl-engine-core/src/engine/regtest_e2e.rs:359-396`](../../rust/shekyl-engine-core/src/engine/regtest_e2e.rs) | the `Linked` arm already declines the managed Tor | yes, already handled |
| [`rust/shekyl-levin/tests/dual_stack.rs:71-72`](../../rust/shekyl-levin/tests/dual_stack.rs), [`rust/shekyl-levin/tests/inbound_cost_bench.rs:166-167`](../../rust/shekyl-levin/tests/inbound_cost_bench.rs) | `--out-peers 0` goes; each passes `--tor off` (Rick, 2026-10-17, for the second) | yes |
| [`scripts/bench/drs_bench.py:256-257`](../../scripts/bench/drs_bench.py) | loses `--keep-fakechain` and `--db-sync-mode` (IG-Q4); the linked daemons gain the Tor-off setting | yes, except the offline seed at [`:291`](../../scripts/bench/drs_bench.py) |
| [`scripts/bench/wss_q1b_regtest_open_edge.sh`](../../scripts/bench/wss_q1b_regtest_open_edge.sh), [`rust/shekyl-wire/tests/vectors/capture_coinbase.py`](../../rust/shekyl-wire/tests/vectors/capture_coinbase.py), [`rust/shekyl-curve-tree/tests/fixtures/gen_ct2_fixture.py`](../../rust/shekyl-curve-tree/tests/fixtures/gen_ct2_fixture.py) | spelling | offline |
| [`scripts/bench/ba_t5_session2_run.sh`](../../scripts/bench/ba_t5_session2_run.sh), [`scripts/bench/ba_t5_session3_run.sh`](../../scripts/bench/ba_t5_session3_run.sh) | the restricted port becomes a view listener; `--in-peers 0` and the P2P bind flags become `clearnet-listen none` | testnet |
| [`rust/shekyl-cli/tests/json_script.rs:291`](../../rust/shekyl-cli/tests/json_script.rs), [`rust/shekyl-cli/tests/scripts/daemon_session.txt:8`](../../rust/shekyl-cli/tests/scripts/daemon_session.txt) | spelling | testnet, offline |
| `daemon_down_hint` in [`rust/shekyl-cli/src/main.rs`](../../rust/shekyl-cli/src/main.rs) | its daemon-down message prints the daemon's network spelling | — |
| `contrib/tor/shekyl-over-tor.sh` at `d26148535e` (deleted by commit (f1)) | passes `--detach`, retired in V3.1, so it is broken today (DC-F8); rewritten or deleted | — |
| [`Dockerfile`](https://github.com/Shekyl-Foundation/shekyl-core/blob/842d36361c/Dockerfile) | spelling; drops `--non-interactive` | — |
| the GUI sidecar (`shekyl-gui-wallet`, `daemon_manager.rs`) | passes `--rpc-view-listen 127.0.0.1:<port>` and no `rpc-admin-listen`, which is refused at start (`INPUT_GRAMMAR.md` §5, RT-W12); a PR in that repository, merged with the cutover | Observed 2026-10-22 (DC-Q8): `shekyl-gui-wallet` dev `479fa1e`, built against this repository's dev `11f8fd1f0`, spawned its bundled `shekyld` with exactly `--rpc-admin-listen none --rpc-view-listen 127.0.0.1:<port> --data-dir <dir>` (`--data-dir` its own word, no `--non-interactive`), and `get_info` answered from the view listener 2.6 s after the spawn. The absent managed Tor is [TB-12](TOR_BUNDLE_DISTRIBUTION.md). The forced stop and the mainnet listener are the FOLLOWUPS rows this section owns |
| `shekyl-dev`: configuration examples, unit files, the stressnet playbook, the Foundation seed recipe (roles only, rule 37) | TOML files at the system path; an explicit `in-peers` goes; a change in that repository under its own authorisation | — |

### 5.2 Gates

`scripts/ci/check_dial_path_freeze.py` (deleted 2026-11-05 with the p2p
remnant cutover, its subject gone — rule 47): PR-3 retired its function
rows; its shrink rows stayed on `src/p2p/net_node.inl`, `src/p2p/net_node.h`
and `src/cryptonote_protocol/levin_notify.cpp` until those files were
deleted (`scripts/ci/dial_path_freeze.tsv`, gone with it). This cutover's
deletions there were free; a line it edited there rather than deleted
carried a dated UNFREEZE line in the dialer brief.
`scripts/ci/check_ffi_signatures.sh` covered every signature in §2.3 and
§4.2 (one surface left after the p2p remnant cutover, `tx_extra_codec`).
`scripts/ci/check_network_uniformity.sh` (deleted 2026-11-05, the C++ it
fenced gone): the FAKECHAIN arms were outside its fence; this cutover
deleted three and added none. The Windows job's daemon smoke test (Rick, 2026-10-14), which replaces
the daemonizer-removal step on today's spellings ahead of the cutover,
boots the built `shekyld.exe` offline on regtest with a fresh data
directory and a free RPC port, waits for `get_info`, stops it over RPC and
asserts exit 0 within a timeout and a created store; the cutover extends
the same job with the Rust `main()` and its one stop path, a second daemon
on the same data directory refused by the lock, a config directory whose
access list grants Users write refused with exit 2, another network's
data directory refused by the marker, and a daemon in its own process
group sent Ctrl-Break taking its one stop path (Rick, 2026-10-22); RT-W14
later adds a service-manager case (install, start, `SERVICE_RUNNING`,
stop).

The cutover's edit of the job's script (`scripts/ci/daemon_boot_stop_smoke.ps1`,
#1072; Rick, 2026-10-14):

- **Say why the daemon never answered.** The `get_info` poll catches and
  ignores every error, so a daemon that listens but keeps answering with
  an HTTP error is reported as a bare timeout. The poll keeps its last
  error and prints it with the timeout message.
- **The store check moves with the store.** The script looks for the
  store under `fake\lmdb\data.mdb`, a path the regtest branch at
  line 484 of `src/cryptonote_core/cryptonote_core.cpp` at `d26148535e`
  makes. Under DC-Q5 an explicit data directory is used as given and the
  network subdirectory is row data for the default layout only, so the
  check asserts the store at the path the cutover gives it. It also
  asserts `shekyld.lock`, present and held while the daemon runs, and the
  `shekyld.network` marker, holding `regtest` and its network id after the
  run (DC-Q15).
- **The Ctrl-Break case has its own launch.** `GenerateConsoleCtrlEvent`
  delivers Ctrl-Break, not Ctrl-C, to a process started in its own process
  group (`CREATE_NEW_PROCESS_GROUP`). .NET's `Process.Start` cannot set that
  flag, so the case starts the daemon through a `CreateProcess` call, and
  it asserts the runner's console before sending the event: the hosted
  runner's process has one attached and no window (the pre-flight line,
  audit §5). The stop asserts the same store and marker as the RPC stop
  (the marker names regtest and its network id) and the log line
  `stop requested by Ctrl-Break`. Window close, logoff and shutdown cannot
  be generated this way at all.

New: the
grammar gate (IG-3, IG-9) over the daemon's table; the snapshot field-count
gate (§2.9); the recipe gate (DC-Q8), asserting that the shipped unit's
paths agree with its `StateDirectory` and `LogsDirectory` and that every
flag a unit or template passes is a live name; the refused-inbound test
(Rick, 2026-10-14), which uses the real safety bound with no option and no
development lever: it starts the daemon with a lowered descriptor limit on
the child (`prlimit` or `ulimit -n`), fills the derived ceiling, and
asserts that the next accept is refused. It runs on Unix only, because
Windows has no per-process descriptor limit (PWD-B1).

### 5.3 Documentation

The option tables at [`docs/EXECUTABLES.md:53-82`](../EXECUTABLES.md) and
[`docs/USER_GUIDE.md:135-190`](../USER_GUIDE.md), and the example at
[`docs/USER_GUIDE.md:115-133`](../USER_GUIDE.md), are generated from the
table and gated (IG-9). `docs/proxies.md` is rewritten for the connector
postures and loses `--add-node`, which never existed.
`SHEKYL_P2P_PROTOCOL.md`'s passage on the derived port advertisement names
`clearnet-listen none` as the operator's way to stay unannounced, where it
names `--in-peers 0` today. `docs/COMPILING_DEBUGGING_TESTING.md`'s Tor
section names `tor-file` where it names `SHEKYL_TOR_BINARY` today. The release notes say
the log budget falls from an effective 5 GiB to 1 GiB (IG-Q19).

---

## 6. Failure modes the types cannot prevent (rule 82)

A contradiction between options is not listed: the sections cannot express
one (§2.1). What remains are inputs the operator can give and states of the
machine. Every refusal is a typed code rendered by IG-11, names what was
wrong and where, says what to do, and happens before anything starts; the
exit status is 2.

| Case | Outcome |
| --- | --- |
| a named config file is missing | refuse, naming the path |
| the file cannot be opened or read | refuse, naming the path and the OS error |
| the file, or a directory above it, can be written by a principal outside the allowlist (§2.4) | refuse, naming the path and the principal found |
| the file holds a secret and can be read outside the allowlist | refuse, naming the key, never its value |
| a symbolic link whose target fails either check | refuse, naming the target |
| the file is not valid TOML | refuse, naming file, line and column |
| an unknown name, on either surface | refuse with the nearest live name (IG-10) |
| a REJECTED or RESERVED name | refuse with its reason (IG-10) |
| a value its kind refuses: a range, a unit, `*` as an origin, a hostname as an endpoint, a relative path, a non-UTF-8 argument | refuse, naming the option, the source and the rule |
| a value on a surface its row forbids: a secret or a command on the command line, the network or `service` in the file | refuse, naming where it may be given |
| a `dev-` option on a network its row does not name, and on mainnet always (IG-8) | refuse |
| no account home and no explicit paths | refuse, naming the options that fix it |
| the data directory cannot be created, or is not a directory | refuse, naming the path and the OS error |
| the data directory is locked by another daemon (DC-N1) | refuse, naming the directory |
| the marker names another network | refuse, naming both networks and the fix (§2.6) |
| the marker names this network with a different network id | refuse with its own code: an earlier release's data after a regenesis; use a fresh `data-dir` |
| a daemon store with no marker | refuse; the directory is never marked after the fact |
| the log location cannot be written | refuse, naming the path |
| the ban file cannot be read, or a line does not parse | refuse, naming the file and the line |
| a listener cannot bind | its owner refuses to start, naming the endpoint, and the daemon stops |
| a runtime change its constructor refuses, such as a log level the grammar does not name (§2.7) | the request fails with the code the startup parse would give, nothing in it is applied, and the daemon runs |
| a set request for a row not marked Runtime | the request fails with the startup-only code; the daemon runs |
| `service` outside the SCM (Windows) | refuse at entry, naming how the service is started |
| `service` on Linux, FreeBSD or macOS | refuse with its typed code: the platform's service manager runs the foreground process |
| `service` on Windows with the machine-wide root missing, mis-owned, or writable outside Administrators, SYSTEM and the service account | refuse with its typed code, naming the root and what was found; the daemon never creates it |

---

## 7. Threat-model addenda (rule 126 A3)

1. **Run code as the daemon's account by writing its config file.** The
   notify commands execute programs. Route: the allowlist and the check
   order of §2.4; a file writable outside the allowlist is never read.
2. **Read a SOCKS credential** from the process list, a log, the
   effective-configuration line or a bug report. Route: file only, shown as
   set, held in Rust, zeroized (§2.5).
3. **Drive a plaintext listener from a web page.** A wildcard origin lets any
   page in the operator's browser read and call the plaintext view
   listener. Route: the origin kind accepts only explicit origins
   (`INPUT_GRAMMAR.md` §5). Today a `*` is worse than permissive: it aborts
   the daemon (DC-F10).
4. **Make the node announce an attacker's relay as its address.** Route:
   only the operator names the public address (§2.8); the peer-learned
   shape is rejected (§8).
5. **Put two daemons, or two networks, on one store.** Route: the lock
   (DC-N1) and the marker (§2.6); DC-F1 checks the store's own contents.
6. **Turn on a development lever on mainnet** through a stray line in a
   file. Route: IG-8's refusal at parse.
7. **Configure an elevated daemon from an unprivileged account on a shared
   Windows host.** Today an elevated daemon's default data directory is
   under `%ProgramData%`, which any local user may create first, and the
   daemon loads `shekyl.conf` from it unasked
   (lines 178 to 216 of `src/daemon/main.cpp` at `d26148535e`): the
   planted file can set the proxy (exposing the node's traffic origin) or
   the log path (an administrator's file write). Route: the auto-load and
   the elevation branch are deleted; a pre-created directory carries a
   write-granting entry for its creator, so the allowlist of §2.4 refuses
   it rather than reading it; only `service` reads the machine-wide
   root, the installer alone creates it with its owner and list, and the
   daemon refuses one that is missing, mis-owned or writable by others
   (DC-Q17).

---

## 8. Rejections, with reopening criteria (rules 21, 126 A4)

- **The peer-learned public address (DC-Q10 (b)).** A peer can make the
  node dial any address it names, and a reflector at the candidate passes
  the self-dial while putting the attacker on every inbound session.
  Reopens on two conditions together: a measured share of inbound-willing
  operators who cannot set `clearnet-advertise`, and a design that tells a
  reflector from a route. Re-evaluated in a P2P design round.
- **UPnP.** Attack surface the managed onion makes unnecessary for inbound.
  Reopens on a ruling that clearnet inbound without an operator-configured
  address is a product requirement.
- **An operator inbound cap (`in-peers`; IG-Q40).** A peer count is a
  poor proxy for what an operator pays, which is bytes: the two rate
  limits bound that, and the descriptor safety bound keeps the process
  whole. Reopens as a byte quota, not a count, when an operator on a
  metered link needs one.
- **A retired-flag table.** Every release before genesis is a wipe. Reopens
  at genesis; the REJECTED rows are the record until then.
- **The blockchain utilities** keep their own option sets until IG Part B
  rules each tool; carried in §10.
- **The daemon's console and positional commands** stay in C++ until
  RT-15's local leg exists and `shekyl-cli` serves them (R8); carried in
  §10.

---

## 9. Sequencing and pre-flight

One cutover PR, based on `dev` with PR-3 merged. It
lands the table, the parse, the sections, the lock, the marker, logging in
Rust, the announcements, the Rust `main()` and the remnant's entry pair,
the notify runner, the one RPC start, every Rust
owner reading its section, the snapshot, the runtime handlers of §2.7,
every deletion of §4, every launcher of §5.1 in this repository, and the
generated documentation. The utilities Part B deletes go in their own PRs (`INPUT_GRAMMAR.md`
§14.1); those that remain (`shekyl-blockchain-import`, `-export`, `-stats`
until the redb cutover, and DRS-E2's `shekyl-e2-trace-export`) keep their
option sets; the descriptors they share with the daemon (`arg_data_dir`,
`arg_testnet_on`, `arg_stagenet_on`, `arg_db_sync_mode`) move into a header
they own, and `src/blockchain_utilities/blockchain_import.cpp`'s call to
`core::init_options` becomes a call into it. The store flip deleted
`shekyl-blockchain-import`, `-export`, `-stats`, `shekyl-mdb-copy` and
`shekyl-e2-trace-export`; the header they were going to own went with them.

Pre-flight (rule 126), recorded in `docs/design/DAEMON_CONFIG_CUTOVER_AUDIT.md`
before the first production commit:

1. Re-pin every citation at the implementation pin; re-run
   the §5.1 census (`rg -l -e shekyld` outside `src/` and `docs/`).
2. Observe every §4.2 before-count non-zero, and check the snapshot's field
   list against the C++ readers on `dev`.
3. Read the daemon-store set for the marker (§2.6) at that pin.
4. Rule 17 at source for every crate the parse and the checks need beyond
   `shekyl-options`.
5. Check whether the hosted Windows runner's process has a console, which
   decides where the Ctrl-Break case of §5.2 runs: in CI, or in the Windows
   lane's local run.
6. Demonstrate DC-F12 with a test before the runner replaces the C++ path:
   a notify spawn through `tools::spawn`, then the managed Tor's exit, whose
   `child.wait()` does not return its status.

Interactions: RT-W10 takes `rpc-listen` from reserved to live and RT-W12
makes `rpc-admin-listen` an X row, refused at start; RT-16 adds the service run mode on top of
the Rust `main()`, and RT-W14's SCM dispatcher hooks the entry of §2.2
step 1; slice 4 deletes the C++ peer-list handler; the RD and
chain-sync lanes do not touch the option surface.

---

## 10. Carries (rule 126 A5: each has a FOLLOWUPS row and a target)

| Carry | Target |
| --- | --- |
| DC-F1, the genesis-at-open check on a store's contents (no longer a blocker) | [`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) |
| DC-N2, the console moves to `shekyl-cli` — LANDED 2026-11-03 (PR #1259) | [`INPUT_GRAMMAR.md`](INPUT_GRAMMAR.md) §13 |
| the blockchain utilities' option sets | IG Part B; this brief §9 |
| the inherited default of `rpc-connections-max` (IG-Q12) — DERIVED 2026-12-24, `default_connection_cap` | RT-O9.4, [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §6.3 |
| the `removed_flags` shim sunset | this brief §4; the row leaves with the files |

---

## 11. Findings established at source (DC-F1…DC-F46)

| Id | Finding | Route |
| --- | --- | --- |
| DC-F1 | `Blockchain::init` creates genesis only in an empty store and checks nothing in a non-empty one (`src/cryptonote_core/blockchain.cpp`) | carried, §10; not a blocker (DC-Q5) |
| DC-F2 | The documented per-network log file never existed: the default path takes the module name first (`contrib/epee/src/mlog.cpp` at `ac3836de90` (lines 64–82)) | absorbed: the network row names the file |
| DC-F3 | SOCKS credentials are parsed and never reach Rust | absorbed, §2.5 |
| DC-F4 | The silent auto-load path ignored `--data-dir` and, on Windows, differed from the data directory | absorbed by DC-Q3 |
| DC-F5 | Dead declarations and readers: the declared `log-file` default, `log-level`'s empty help, `rpc-response-soft-limit`, `tos-flag`, `p2p-ignore-ipv4`, `nodetool::arg_offline`, `Blockchain::m_offline`, `core_rpc_server::add_host_fail`, `tools::file_locker` | absorbed, §4 |
| DC-F6 | Eight TLS and login descriptors are built for every `rpc_args::descriptors` and registered for nothing | absorbed, §4 |
| DC-F7 | The deployment recipe disagreed with itself: `utils/conf/shekyld.conf` against the shipped unit | absorbed by DC-Q8 |
| DC-F8 | `contrib/tor/shekyl-over-tor.sh` passes a flag retired in V3.1 | absorbed, §5.1 |
| DC-F9 | A list given on both surfaces kept only the command line's, undocumented | absorbed: IG-6 makes it the rule |
| DC-F10 | A `*` origin aborts the daemon after its log says RPC started. `shekyl_daemon_rpc_start` returned a handle and spawned the server (lines 208 to 212 of `rust/shekyl-daemon-rpc/src/ffi_exports.rs` at `d26148535e`); the task builds the CORS layer ([`rust/shekyl-daemon-rpc/src/server.rs:87-115`](../../rust/shekyl-daemon-rpc/src/server.rs)); tower-http 0.6.8 panics on a wildcard passed to `AllowOrigin::list` (its `allow_origin.rs`, lines 60 to 64, read at source); the workspace builds with `panic = "abort"` in both profiles (`rust/Cargo.toml`, lines 671 to 676), so the process ends; no panic hook is installed, so the reason reaches standard error only. Entries that are not valid header values are logged and dropped ([`rust/shekyl-daemon-rpc/src/server.rs:100-102`](../../rust/shekyl-daemon-rpc/src/server.rs)) | absorbed: the origin kind refuses both at parse |
| DC-F11 | A list option with no values was "present" to the C++: the vector semantic installs an empty default (`src/common/command_line.h` at `ac3836de90` (lines 179–183)) and `has_arg` tests the map entry (`src/common/command_line.h` at `ac3836de90` (lines 256–262)), so every start declared a closed network with no peers. PR-3 reads an empty declaration as none on the Rust side (`6fc926404`) | absorbed: the closed-network declaration is absent or non-empty |
| DC-F14 | `/pop_blocks` is not limited to regtest today. Neither its handler ([`src/rpc/core_rpc_server.cpp`](../../src/rpc/core_rpc_server.cpp)) nor the chain code checks the network, and the route is only `AdminOnly` ([`rust/shekyl-daemon-rpc/src/server.rs:349-351`](../../rust/shekyl-daemon-rpc/src/server.rs)), so a caller on the loopback admin listener can rewind a mainnet chain; the harness comment calling it "FAKECHAIN-gated" ([`rust/shekyl-engine-core/src/engine/regtest_e2e.rs:771`](../../rust/shekyl-engine-core/src/engine/regtest_e2e.rs)) is false | closed by RT-W10 step 1 (`RPC_CHANNEL.md` §6.4): the route is an armed test lever, served only with `--dev-rpc`, and the harness comment names it so |
| DC-F13 | On Windows a run-as-user daemon is terminated, not stopped, by every console event but Ctrl-C and Ctrl-Break: the handler logs "Exiting without saving" and returns `FALSE` for window close, logoff and shutdown (`src/common/util.h` at `d26148535e` (lines 193–201)), so RT-16's "stops at logout" does not hold today. Low severity: the stores are transactional and Tor exits through `TAKEOWNERSHIP` | absorbed: one stop path for every signal, console event and SCM control (§2.2 step 9) |
| DC-F12 | The first notify command switches child reaping off for the whole process. `tools::spawn` sets `signal(SIGCHLD, SIG_IGN)` after a spawn it does not wait for (line 124 of `src/common/spawn.cpp` at `d26148535e`); from then on the kernel reaps every child, the managed Tor included, which the Rust side waits on ([`rust/shekyl-tor-control-client/src/control/actor.rs:616`](../../rust/shekyl-tor-control-client/src/control/actor.rs), [`:1011`](../../rust/shekyl-tor-control-client/src/control/actor.rs)). Under tokio 1.51.0 on Linux the pidfd reaper's wait then fails with `ECHILD` instead of an exit status; on macOS and FreeBSD the `SIGCHLD` handler tokio relies on is overwritten and the wait never completes | absorbed: the Rust runner reaps its own children and never changes a signal disposition (§2.10); pre-flight demonstrates it (§9) |

DC-F15…DC-F25 are the Rust-binary brief's (Rick, 2026-11-01); DC-F26
through DC-F34 were made in that PR's work and fixed in it (DC-F29 to
DC-F33 by its own CI legs, which run every target the §4 hosts do not
cover; DC-F34 is a finding against the brief's §4.3 check itself, ruled
by Rick in the PR's second review, 2026-11-02; DC-F35 was made by the
test that review asked for and is the Rust runtime's to fix; DC-F36 to
DC-F41 were made by Rick's Windows test of the PR, 2026-11-02, and
fixed or recorded in it; DC-F42 and DC-F43 by the design agent's third
review of that run, 2026-11-02, and fixed in it).

| Id | Finding | Route |
| --- | --- | --- |
| DC-F15 | The entry ABI grew a field per lane. `ShekylDaemonEntry` was a `repr(C)` struct the C++ `main` filled and `shekyl_daemon_main` read, with a layout assertion and a unit test pinning it; each lane that needed the entry to carry something added a member, so the C++ `main` was still a parser of a kind, and the layout gate's own history records a field typed wrong (`scripts/ci/ffi_layout_gate.cpp`) | absorbed by DC-Q19: the struct, its gate and its test are deleted with the C++ `main`; the remnant is reached by a plain-Rust pair |
| DC-F16 | `std::rt::lang_start` never ran. With a C++ `main` the stack-overflow guard was not installed, the `SIGPIPE` disposition was the C runtime's, and `std::env::args_os` was filled only where glibc's `.init_array` constructor did it, so on FreeBSD, musl and the other non-glibc Unix targets a read of `args_os` ignored `--network`, `--data-dir`, `--help` and an unknown name and started the daemon on the mainnet defaults; `from_process_entry` carried the C argv around the gap | absorbed by DC-Q19: the binary's entry runs `lang_start`; `from_process_entry` is deleted |
| DC-F17 | A second owner of crash output. The `STACK_TRACE` `__cxa_throw` hook reached `shekyld` through `stack_trace.cpp`'s membership in `common`: in a non-STATIC build its object defines `__cxa_throw` itself, resolving `__real` through `dlsym` per throw, so every binary that linked `common` resolved its throws to the hook before libstdc++ was searched, and a C++ throw could write a `[stacktrace]` dump to standard error past the Rust log sink, against DC-Q13's one owner (observed: a refused RPC bind printed nine frames; DC-F27 is the measurement) | fixed in the Rust-binary PR: `stack_trace.cpp`, `enable_stack_trace` and libunwind are deleted (DC-Q19's deletion list, 2026-11-02); `nm shekyld` shows `U __cxa_throw` and no `log_stack_trace`; `on_startup` is gone (DC-Q22) |
| DC-F18 | The remnant's start chores were the C++ `main`'s, kept past their reason: `tools::on_startup` (crash handler, locale probe, glibc 2.25 warning, an OpenSSL init OpenSSL has done itself since 1.1.0), the FAT32 warning, `create_directories_if_necessary` on a directory Rust had already created and locked (DC-Q15), and a banner IG-14's effective-configuration line replaced | absorbed by DC-Q22: deleted |
| DC-F19 | The tracing forwarder was installed by C++ inside `run`, through the C export `shekyl_log_install_tracing_forwarder`, so the subscriber behind the remnant's first `MCLOG` depended on a C++ call order | absorbed by DC-Q22: `shekyl_logging::install_tracing_forwarder` is called by `shekyl_daemon::run` right after `init`; the C export, its declaration and its C test are deleted (DC-Q19's deletion list, 2026-11-02) |
| DC-F20 | The link is a cycle. Rust calls C++ (`shekyl_remnant_run`) and C++ calls Rust back (`shekyl_*`, the one Rust image's exports); a one-pass linker given the C++ archives after the Rust objects leaves the back-references unresolved, and `CMAKE_EXE_LINKER_FLAGS` does not reach a Corrosion-imported target | absorbed by DC-Q23: `shekyl_rust_link_cxx_closure` wraps the C++ closure in `--start-group … --end-group` and, on GNU-ld-shaped linkers, adds a response file of `--undefined=<symbol>` read off the closure's archives (DC-F29); an nm gate holds one tracing `GLOBAL_DISPATCH` in the staged binary |
| DC-F21 | The process hardening ran late and the remnant's stack was unstated. `prctl(PR_SET_DUMPABLE, 0)` sat in `shekyl_remnant_run`, after the configuration was parsed, the data directory opened and keys read, so a fault before it was dumpable; `RLIMIT_CORE` was not touched and Windows' error mode was not set. The thread that ran the remnant took the default stack, which `RUST_MIN_STACK` changes | absorbed by DC-Q21 (`harden_process` first) and §2.2 step 7 (`REMNANT_STACK_BYTES`, 2 MiB, stated in `rust/shekyl-daemon/src/run.rs`) |
| DC-F22 | `/GS-` in the MSVC definitions (root `CMakeLists.txt`) disabled the compiler's stack-buffer security checks for every C++ object, which the Rust binary links. Nothing in the tree or its history recorded why | absorbed by DC-Q24: deleted; the comment in its place records the absence |
| DC-F23 | The hardening flag list was a claim, not a reading. `LD_SECURITY_FLAGS` and `STATIC_FLAGS` are set in the root `CMakeLists.txt` and reached the C++ executables through `CMAKE_EXE_LINKER_FLAGS`, which a Corrosion-imported target does not read; no gate read PIE, RELRO, `BIND_NOW`, the stack flag or the PE characteristics off a built binary | absorbed by DC-Q21: the flags reach rustc through `corrosion_add_target_local_rustflags`, and `check_binary_hardening.sh` reads them off every staged binary in `build.yml` and `depends.yml` |
| DC-F24 | `SHEKYL_PROTOCOL_VERSION` in `src/cryptonote_config.h` had one C++ reader, `main.cpp`'s banner; `SHEKYL_RELEASE_NAME` was a literal in `src/version.cpp.in`, outside `cmake/Version.cmake` | absorbed by DC-Q20 |
| DC-F25 | Five snapshot fields had no C++ reader: `fixed_difficulty`, `txpool_weight_max`, `mine_address`, `mine_threads` (the Rust miner reads `mine-address` from the configuration itself) and `data_dir` (the chain is the Rust store; core opens no LMDB). The count gate pinned a number and could not see a reader leave. Of the grammar rows named beside them, `txpool-weight-max` is a REJECTED row (IG-Q11), `mine-threads` is read by the node's miner, and `dev-difficulty` is read by `rust/shekyl-node/src/lib.rs`'s `rules_of` into `ChainRules::new` | absorbed by DC-Q19's deletion list: the five fields are deleted and `check_snapshot_readers.py` holds the structure to its readers; the three rows stay |
| DC-F26 | Retiring the daemon image took `shekyl_daemon_ctl_*` out of `unit_tests`' link: the C++ test reached those exports through the image, and the exports lived in `shekyl-daemon-rpc`, which `shekyl-ffi` did not link | fixed in the Rust-binary PR: the exports are their own crate, `rust/shekyl-daemon-ctl`, which `shekyl-ffi` re-exports; the server stays out of the archive (DC-F30). Accepted 2026-11-02; the crate left with the C++ console (2026-11-03) |
| DC-F27 | The measurement behind DC-F17: with `stack_trace.cpp` in `libcommon`, a refused RPC bind on the Rust `shekyld` printed nine `[stacktrace]` frames to standard error past the Rust log sink; the `--wrap=__cxa_throw` link flag was not the only path to the hook | fixed in the Rust-binary PR with DC-F17: the hook, its library, `enable_stack_trace`, its unit test and libunwind are deleted; `util.cpp`'s `setup_crash_dump`, dead once `on_startup` went, is deleted with them (DC-Q19's deletion list, 2026-11-02) |
| DC-F28 | The C++ daemon's CMake target was named `daemon` (`shekyl_add_executable(daemon …)`, `OUTPUT_NAME shekyld`); `corrosion_import_crate` names the Rust binary's build target `cargo-build_shekyld` and `shekyld` is its IMPORTED target with no build step, so `cmake --build … --target daemon` (and `--target shekyld`) is refused. Six live sites still named the old target after §3's rename: the nightly full-parity job of `.github/workflows/randomx-v2-differential.yml`, three recipes in `docs/COMPILING_DEBUGGING_TESTING.md`, the `SHEKYLD_BIN` hint in `rust/shekyl-engine-core/src/engine/regtest_e2e.rs`, `check_randomx_symbol_isolation.sh`'s FATAL line, and `rust/shekyld/build.rs`'s own warning (which named `shekyld`). Found by the §4 acceptance builds (the old spelling failed on every host) | fixed in the Rust-binary PR: every live site names `cargo-build_shekyld`; `git grep -E -- '--target[ =]+(daemon\|shekyld)\b'` outside `docs/completed`, the CHANGELOG and the audit trail → 0 |
| DC-F29 | `--undefined-glob` is lld's. `shekyl_rust_link_cxx_closure` passed `-Wl,--undefined-glob=shekyl_*` for every non-MSVC, non-Apple target; GNU ld (binutils) has no such option, and the depends x86_64 Linux leg failed linking `shekyld` with `unrecognized option`. The local x86_64 Linux build passed because rustc ≥ 1.90 links `x86_64-unknown-linux-gnu` with rust-lld by default; FreeBSD's system linker is lld; the Pi's (binutils 2.46), the depends containers' and MinGW's is GNU ld. Found by the PR's own depends run | fixed in the Rust-binary PR: `cmake/RustLinkUndefined.cmake` lists, with nm over the C++ closure's built archives, every `shekyl_*` symbol they leave undefined, writes one `--undefined=<symbol>` per line to `<build>/shekyld-undefined.rsp` (regenerated when an archive changes; FATAL on an empty list, rule 47), and `shekyl_rust_link_cxx_closure` passes `-Clink-arg=-Wl,@<rsp>`; both ld and lld read it. The nm-candidate resolution is `shekyl_nm_candidates` in `cmake/BuildRust.cmake`, shared with the dispatcher gate. Falsifier: `rg -n 'link-arg=-Wl,--undefined-glob' cmake` → 0 and the depends x86_64 Linux leg links `shekyld`. **The mechanism is deleted 2026-11-05 with the C++ closure it linked (DC-Q23 superseded); `shekyld` has no C++ to resolve** |
| DC-F30 | DC-F26's fold put a C++-importing crate in the archive every C++ binary links. `shekyl-daemon-rpc` imports `core_rpc_ffi_*` and `shekyl_rpc_*` from the C++ `rpc` library; rustc shares monomorphizations across an archive's crates, so a linker resolving `serde_json::de::Deserializer::parse_exponent_overflow` for a `shekyl_ffi` member pulled a `shekyl_daemon_rpc` member into `shekyl-gen-ssl-cert`, which links no `rpc`. The depends Cross-Mac aarch64 leg (classic cctools ld64) failed on `_core_rpc_ffi_create` and six siblings; Apple's ld-prime and lld resolve the same inputs without extracting it, which is why the native Mac acceptance and the Linux legs did not see it. Those seven were the archive's only first-party C++ imports | fixed in the Rust-binary PR: `ctl_client.rs` is its own crate, `rust/shekyl-daemon-ctl` (the same exports and tests); `shekyl-daemon-rpc`'s console depends on it and `shekyl-ffi` re-exports it in place of the server. `libshekyl_ffi.a` now imports no symbol any archive under `build/src` or `build/contrib` defines (nm intersection empty; the pre-change archive listed the seven). `tests/unit_tests/CMakeLists.txt`'s trailing `rpc` resolved nothing the earlier occurrence did not and is deleted (DC-Q19's deletion list, 2026-11-02). The one live citation of the old path (`RPC_CHANNEL_RT_W10_PREFLIGHT.md` F-6, F-22) moved with the file; left behind, it raised the dead-citation ratchet (`check_doc_claims.py`) to 44 against its baseline of 43. Falsifier: `comm -12 <(nm -u libshekyl_ffi.a …) <(nm --defined-only -g build/src/**/*.a build/contrib/**/*.a …)` → empty, and the Cross-Mac aarch64 leg links `shekyl-gen-ssl-cert` |
| DC-F31 | `shekyl_rust_link_cxx_closure` refused every generator expression but `$<LINK_ONLY:>`, and the MSVC configure stopped on `$<$<NOT:$<CONFIG:DEBUG>>:…/libssl.lib>`: CMake stores the `optimized` / `debug` keywords of `target_link_libraries` as `$<$<NOT:$<CONFIG:DEBUG>>:x>` / `$<$<CONFIG:DEBUG>:x>`, and `OPENSSL_LIBRARIES` under vcpkg is such a pair (the Unix builds see one plain path there, which is why no §4 host saw it). Found by the PR's own Windows MSVC job | fixed in the Rust-binary PR: the two keyword spellings are classified, the condition travelling onto the flag (`$<cond:-Clink-arg=x>`), which Corrosion evaluates per configuration exactly as it evaluates its own conditional link arguments; the inner item must be a library file or name, anything else still stops configure by name. Verified on Linux by giving the remnant `optimized`/`debug` pairs: the optimized member appears once in the Release rustflags, the debug member not at all, no empty argument. Falsifier: `rg -n 'CONFIG:' cmake/BuildRust.cmake` → the two classifying branches, and the Windows MSVC job configures and links `shekyld` |
| DC-F32 | `scripts/ci/check_binary_hardening.sh`'s PE arm judged PE32+ from a tool's text: it ran the first of objdump / llvm-objdump / llvm-readobj / dumpbin that answered and matched spellings. On both Windows legs of `ce5aa717cc` (the MSVC daemon job, the Win64 depends job) the text it read carried the DllCharacteristics bits, which it parsed, and the magic in a spelling it did not, so a 64-bit `shekyld.exe` with every bit set was reported "not a PE32+ image"; which candidate had answered, the gate did not say. ELF and Mach-O read fine on every host | fixed in the Rust-binary PR: the PE arm reads the headers' bytes with `od` (`e_lfanew` at 0x3c, the `PE\0\0` signature, Machine, SizeOfOptionalHeader, Magic, DllCharacteristics at optional+70) and prints each value it judges; a truncated file, a missing signature, a PE32 image or a missing bit is its own FAIL line, and `od`'s end-of-file exit is absorbed so the gate cannot end without a verdict (rule 46). Checked against synthetic PE32+/PE32/truncated images and a real PE32+ image, where the values read match `objdump -p`. Falsifier: `rg -n 'objdump\|dumpbin' scripts/ci/check_binary_hardening.sh` → no PE use, and both Windows legs pass the gate on `shekyld.exe` |
| DC-F33 | `check_test_only_features.py` records `shekyl-rpc-client`'s cross-crate `std` enablements by enabler name, and DC-F30 renamed one: the console's HTTP client moved from `shekyl-daemon-rpc` to `shekyl-daemon-ctl` with its `shekyl-rpc-client = { features = ["std"] }` edge, so the gate read one grandfathered hit vanished and one new, red on both. Found by the `rust` workflow on `ce5aa717cc`, the first run of that workflow to finish on a head carrying DC-F30 | fixed in the Rust-binary PR: the entry names `shekyl-daemon-ctl` for the same hit, its note saying why; the shrink-only set is the same size. Falsifier: `python3 scripts/ci/check_test_only_features.py` → OK with "trigger met and grandfathered (shrink-only): 15" |
| DC-F34 | The brief's §4.3 check sent a signal where it meant a fault. `kill -SEGV` on the running daemon was absorbed once: Rust's runtime installs a `SIGSEGV`/`SIGBUS` handler before `main` that prints "has overflowed its stack" and aborts on a guard-page fault and, on any other delivery, restores the default disposition and returns so the faulting instruction re-executes and ends the process by the signal. A sent signal re-executes nothing, so the daemon survived it; a real fault does not. The PR first read that as a defect and had `harden_process` set both to `SIG_DFL` (`e6392ac291`), which defended nothing (a sender who can signal the daemon has `SIGKILL`) and cost the runtime's message, the one line that tells a stack overflow from memory corruption (the reason `lang_start` is kept, DC-F16). Rick, review 2, 2026-11-02: the test was wrong, not the daemon | the `SIG_DFL` step, its read-back test and the DC-Q21 tradeoff text are reverted in the Rust-binary PR; §4.3 is replaced by `rust/shekyl-process/tests/dc_q21_a_fault_ends_by_signal.rs`, two child-process tests on Unix that re-execute the test binary in a mode calling `harden_process` first: (a) a write through a null pointer ends the child by `SIGSEGV` and no core file appears in its working directory (red if the child exits with a status, and red with `core.<pid>` listed when the hardening is removed on a host whose `core_pattern` is a file name); (b) unbounded recursion on a spawned thread prints the runtime's overflow message on standard error and ends it by `SIGABRT` (red if the message is absent). Run on the Linux workstation, the floor device, the Foundation FreeBSD box and the Foundation Mac; results in the PR body |
| DC-F35 | On FreeBSD the Rust runtime's stack-overflow handler does not recognise a spawned thread's overflow. Found by test (b) of DC-F34 on the Foundation FreeBSD box (15.1, rustc 1.94.0): the child ended by `SIGSEGV` with no message, and a plain Rust program did the same while its `main` thread's overflow printed the message. Mechanism, read at the fault: libthr protects its own guard page below the range it reports as the stack, so the kernel's `MAP_STACK` guard (`security.bsd.stack_guard_page`, default 1) moves up into the lowest page of that range; the first inaccessible address is `stackaddr + 0xff8`, and std's `current_guard()` for FreeBSD (`library/std/src/sys/pal/unix/stack_overflow.rs`) checks `stackaddr - guardsize..stackaddr` only, so the handler restores `SIG_DFL` and returns. std's own main-thread path names the mechanism ("if we try to remap the bottom of the stack ourselves, FreeBSD's guard page moves upwards") and avoids it there; the spawned-thread path does not. Every thread of the daemon but `main` is spawned, so on FreeBSD an overflow in the daemon ends by `SIGSEGV` with no message | not fixable here: the range is std's. The FreeBSD arm of `a_stack_overflow_after_hardening_prints_the_runtimes_message_and_aborts` asserts `SIGSEGV` and no message, so the defect is read every run and the arm goes red when std's handler recognises the page; the DC-Q21 row and the FOLLOWUPS row carry the caveat. Falsifier: that arm failing with "DC-F35 has lifted" on FreeBSD; then delete the arm and the caveats. The upstream report is Rick's call (PR body) |
| DC-F36 | The installer wrote every HKLM key in the 32-bit registry view. `makensis` builds a 32-bit program, and on 64-bit Windows its `WriteRegDWORD HKLM` is redirected to `SOFTWARE\WOW6432Node\…` unless the script selects the 64-bit view; `shekyl.nsi` never did, so `ExcludedApplications\shekyld.exe = 1`, `Software\Shekyl` and the Uninstall key all landed under `WOW6432Node`, where WER does not read an exclusion for a 64-bit `shekyld.exe`. Found by Rick's Windows test of #1254 (2026-11-02, `check_summary.txt` in `shekyl-dev`) | fixed in the Rust-binary PR: `.onInit` and `un.onInit` call `SetRegView 64`, `.onInit` reads `InstallDir` itself because `SetRegView` does not reach `InstallDirRegKey`, and a 32-bit Windows is refused at start. Falsifier: after an install, `reg query "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\ExcludedApplications" /reg:64` lists `shekyld.exe` and `/reg:32` does not |
| DC-F37 | The brief's `makensis` line failed as written: `LicenseData: open failed "LICENSE"`. `makensis` resolves a relative path against the script's directory, not the working directory, and the script's default `LICENSE_FILE` was `LICENSE`, a file that exists three directories up; `gitian.yml` passes an absolute `-DLICENSE_FILE` and never met it. Found by Rick's Windows test of #1254 | fixed in the Rust-binary PR: the default is `..\..\..\LICENSE`, the script's header states the invocation `gitian.yml` uses, and the unreferenced `${StrRep}` instantiation that produced warning 6010 is dropped. Checked with makensis 3.11 on Linux: the script compiles with no defines but `BIN_DIR` and `OUTPUT_FILE` |
| DC-F38 | A machine-wide `LocalDumps` policy captures a dump of an excluded name. With `ExcludedApplications\shekyld.exe = 1` set by hand in the 64-bit view, WER still wrote `%LOCALAPPDATA%\CrashDumps\shekyld.exe.<pid>.dmp` for a fault (`0xC0000005`) and for an abort (`0xC0000409`); a control program named otherwise produced dumps and `Application Error` 1000 events the same way, so the check was valid. The documentation agrees: `LocalDumps` "is configured and controlled independently of the rest of the WER infrastructure", `ExcludedApplications` (what `WerAddExcludedApplication` writes) governs reporting, a per-application `LocalDumps\<name>` subkey can change only the folder, count, type and flags of the dumps it takes, never whether it takes them, and creating that subkey where no policy exists would turn collection on. The PR's DC-Q21 text, CHANGELOG line and `harden_process` doc all said the exclusion was the dump control; it is not. Found by Rick's Windows test of #1254 (review 2 §3) | fixed in the Rust-binary PR (review 3 §4): the daemon forbids its own dumps from inside, as on Unix. `harden_process` installs a top-level unhandled-exception filter (`SetUnhandledExceptionFilter`) that ends the process with `TerminateProcess` and the exception's code as the exit status, before WER's fault path runs; the panic hook ends the process the same way with `0xC0000409` instead of returning into `abort`, whose `__fastfail` passes no filter. A first record of this row said the filter would miss "the runtime's abort and stack-overflow path"; that premise was half wrong (rule 16): std's Windows stack-overflow handler is a vectored handler that prints and *continues the search*, so the filter does see an overflow, and only the abort is fail-fast, which the hook now avoids. Uncovered and documented: an allocation failure's abort, OS-heap corruption and C++ `/GS` checks, for which the installer's exclusion (64-bit view) is the backstop against a report leaving the machine and a `LocalDumps` policy can still capture a dump. The DC-Q21 row, the CHANGELOG, `harden_process`'s doc, the installer's comment and the operator guide say so. Check: `rust/shekyl-process/tests/dc_q21_a_fault_ends_with_its_code.rs` (a fault → `0xC0000005`, an overflow → the message and `0xC00000FD`, a panic → the hook's line and `0xC0000409`; no `<exe>.<pid>.dmp` in the default `LocalDumps` folder), run by the MSVC job (DC-F39) and, on a machine with a `LocalDumps` policy, by Rick; with the filter removed, that machine writes the dump, as the 2026-11-02 run showed. **Amended by DC-F44 (Rick's second Windows run, 2026-11-02):** the check as first written read a folder that is empty on most machines and inherited its parent's error mode, so it could pass for nothing; it now sets its own scratch `LocalDumps` policy and proves WER reacts with an unhardened control child. And "with the filter removed, that machine writes the dump" was the first run's inference from the hardened-vs-unhardened pair, not a measurement of the filter alone: the second run removed the filter alone and saw no dump — `SEM_NOGPFAULTERRORBOX` closes the path on its own — and removed both and saw the dump. The red of the test is both lines gone |
| DC-F39 | `shekyl-daemon`'s lib test did not link on MSVC: `LNK2019` on `core_rpc_ffi_create`, `core_rpc_ffi_destroy`, `core_rpc_ffi_stem_tallies`, `core_rpc_ffi_free_string`, `shekyl_rpc_net_stats`, `shekyl_rpc_connections` and `shekyl_rpc_connections_free`, the C++ `rpc` library's exports that `shekyl_daemon_rpc::core::CoreRpc` calls. The lib test links no C++; GNU ld and lld discard the unreferenced sections with their references, so the Linux, macOS and FreeBSD test links never asked for the seven, and `link.exe` resolves every symbol of every object it pulls before `/OPT:REF` discards anything. No CI job ran the daemon crates' tests on Windows. Found by Rick's Windows test of #1254 (§2.5) | fixed in the Rust-binary PR, twice. First (records-was): `rust/shekyl-daemon/src/lib.rs` carried a `cfg(test)` `unit_test_link_stubs` module with the seven, each the "no core here" answer its twin in `shekyl-daemon-rpc` gave, and the MSVC job of `build.yml` ran the daemon crates' tests as a blocking step with a floor per lib test binary. Then review 3 §2 read the stubs as the symptom they were — a library crate importing C++ by name — and DC-F43 removed the cause: no library declares a C++ import, so the lib test asks the linker for no C++ symbol and the stubs are deleted. What stays of this row is the MSVC test step (now `-p shekyl-ffi -p shekyl-daemon-config -p shekyl-daemon -p shekyl-daemon-rpc -p shekyl-options`, floors per binary). Falsifier: that step green on the PR's head with `rg unit_test_link_stubs rust` → 0 |
| DC-F40 | Nine tests held on Windows only by their fixtures. Seven in `shekyl-daemon-config` and, by the same construction, two in `shekyl-options` wrote `/srv/op`, `/opt/tor`, `/usr/bin/logger` and `/path` where an absolute path was meant: on Windows `Path::is_absolute` is false for a rooted path with no drive, so the path kinds refused the value as syntax (`ValueSyntax` where `ValueConflict` was asserted) or built `/srv/op\Shekyl` against an expected `/srv/op/.shekyl`. Two more compared a committed fragment and this crate's own source against LF text, and a `core.autocrlf=true` checkout — the hosted Windows runners' default — hands both back with CRLF. Found by Rick's Windows test of #1254 (§2.5) | fixed in the Rust-binary PR: an `abs(unix)` fixture helper spells each path as the host does (`C:` and backslashes on Windows), the expected root is `Shekyl`/`.shekyl` by `cfg!(windows)` as `paths.rs` is, TOML fixtures quote the result as a literal string, `docs.rs` maps the example's `/path` values to the host's spelling before parsing (the example itself stays one Unix-spelled file for every platform), and the two text comparisons normalise `\r\n`. This row first said "no `.gitattributes` change: pinning `eol=lf` on source files would fix the checkout the tests ran in and leave the next file to fail the same way" (records-was); review 3 §3 ruled the other way and DC-F42 pins the tree to one line ending, which fixes the checkout *and* keeps the test-side normalisation, so a fixture read either way holds. The MSVC job's test step (DC-F39) now also runs `shekyl-options`. Falsifier: that step green |
| DC-F41 | The mining-at-start acceptance was written without the declaration it depended on. The Unix acceptance scripts started the regtest node with `--clearnet off --tor off`; the Windows brief and the row above said only `--network regtest --dev-difficulty 1 --mine on --mine-address <a>`, and the operator guide's "Mining from start" named no condition at all. Run as written, the node has `clearnet = on` and `tor = managed`, is alone on its network, publishes `NoView`, and the miner reports `no_template` with `mine.not_synced` (`sync = no_view`) while the height stays at 1; with both connectors off it mined 13 → 76 in a minute. That is CS-Q2 step 8 as ruled (`P2P_3_CHAIN_SYNC_BRIEF.md`, "a lone genesis node on an open network has `NoView` … does not mine"; `shekyl_chain_sync::Declaration`), not a defect: `dev-sync` sets the model's `Requesting` (`rust/shekyl-node/src/lib.rs`, `rust/shekyl-chain-sync/src/model.rs`), whether it asks peers for blocks, and not the declaration, and a node with a connector on still has a network it could be behind. Found by Rick's Windows test of #1254 (§2.4) | fixed in the Rust-binary PR: the "Mining at start" row and `USER_GUIDE.md` "Mining from start" state the rule and both ways to declare a lone node (`--clearnet off --tor off`, or `p2p-closed-peer`), and that `dev-sync` is not that lever. One addition (review 3 §1, rule 82): a start with `mine = on` on a node declared `Open` announces once, with the posture, that the miner waits for a view of the network and that a node mines alone only when declared offline or closed (`shekyl_daemon::run::mining_notice`, repeated by `--config-verify`; `shekyl_node::declaration` is public for it); `mine_on_with_an_open_declaration_announces_that_the_miner_waits_for_a_view` is the test. `dev-sync` is left as it is: it is the model's `Requesting`, and making it a declaration would give one lever two jobs (rule 05) |
| DC-F42 | The tree had no line-ending rule, and the daemon's config loader had no CRLF test. A `core.autocrlf=true` checkout (the hosted Windows runners' default, and a Windows operator's) hands every text file back with CRLF, which DC-F40 met in two tests and answered in the tests alone; nothing stated what a Windows operator's `shekyld.toml` saved by Notepad reads as, and nothing said whether the generated example reaches a Windows operator as a file. Made by review 3 §3 of #1254 (the design agent, 2026-11-02) | fixed in the Rust-binary PR: `.gitattributes` sets `* text=auto eol=lf`, `*.bat`/`*.cmd` `eol=crlf`, and pins `-text` on the ten files that carry CRLF or mixed endings on purpose (three benchmark captures, three vendored issue transcripts, the three Boost portable-archive headers, one fuzz corpus entry); `git add --renormalize .` changed nothing, so the rule describes the tree as committed. `a_crlf_file_builds_what_its_lf_twin_builds` (`shekyl-daemon-config`) reads a CRLF `shekyld.toml` to the same `DaemonConfig` as its LF twin and places a CRLF file's refusal on its line. `docs.rs` states that the generated example is not shipped as a file — no installer or `install` target carries `docs/generated/shekyld.example.toml`; a Windows operator meets its text in `USER_GUIDE.md`. The MSVC job runs `shekyl-daemon-rpc`'s tests as well (floor 250). Falsifier: `git ls-files --eol` lists no `i/crlf` or `i/mixed` entry without a `-text` attribute; the test red with the normalisation removed |
| DC-F43 | Three library crates imported C++ symbols by name — `shekyl-daemon-rpc/src/ffi.rs` (the seven core reads and three `shekyl-ffi` entries it cannot reach by dependency), `shekyl-node` (`shekyl_shell_relay_local`) — so every test binary of theirs and of `shekyl-daemon` asked the linker for C++ it did not link, which GNU ld and lld forgave and MSVC did not (DC-F39), and the fix of the day was a `cfg(test)` stand-in per symbol: a stub that compiles into a test and hides the import it shadows. Two more facts of the relay entry fell out: no gate had ever checked its import (shekyl-node's block was not in `check_cpp_import_signatures.py`'s list), and its declaration sat in `src/shekyl/shekyl_ffi.h`, the Rust-export header, where `check_ffi_signatures.sh`'s stale-declaration leg was satisfied by the stubs' `extern "C" fn` of the same name. Made by review 3 §2 of #1254 (the design agent, 2026-11-02) | fixed in the Rust-binary PR (`19c8f32993`): `rust/shekyld/src/main.rs` holds the one `extern "C"` block for every C++ function Rust calls and hands them in as one value — `shekyl_daemon::Remnant { run, stop, relay_local, core: CoreSeam }`. `shekyl_daemon_rpc::seam::CoreSeam` is eleven function pointers (the seven C++ reads and the four `shekyl-ffi` Rust entries, reached the same way), `ABSENT` the "no core here" seam, installed once by `shekyl_daemon::main` and read through `seam()`; `shekyl_node::OpenArgs::relay_local` is an `Arc<dyn Fn(&[u8]) -> bool>` as `request_stop` is. Every `cfg(test)` stand-in is deleted; a test's remnant is `Remnant::absent_core` and a test's relay `no_relay()`. The relay entry is declared in `src/cryptonote_core/cryptonote_core.h` beside its definition. The gate gates `rust/shekyld/src/main.rs` alone (10 imports checked, the relay among them for the first time) and adds a placement leg that reads every other `extern "C" {` block under `rust/` and fails an import whose name a header under `src/` declares (rule 47: reading none is exit 2; selftest for both ways). Falsifier: `rg 'extern "C" \{' rust --glob '!rust/shekyld/**'` lists only `randomx-v2-sys` (its own C library) and `shekyl-daemon-config/src/acl.rs` (libc); `rg -l 'no_mangle' rust/shekyl-node rust/shekyl-daemon/src/lib.rs` → 0; `python3 scripts/ci/check_cpp_import_signatures.py` green |
| DC-F44 | The Windows acceptance of DC-F38 could pass for nothing, and two of its claims were wrong. (1) Its dump check read `%LOCALAPPDATA%\CrashDumps`, which a `LocalDumps` policy writes to only when one is in force; on a machine with none the folder is empty and the "no dump" assertion holds whatever `harden_process` does. (2) Every child inherited its parent's error mode; the shell Rick ran from carried `0x8003` (`SEM_FAILCRITICALERRORS \| SEM_NOGPFAULTERRORBOX \| SEM_NOOPENFILEERRORBOX`), which alone keeps Windows Error Reporting out of every child, so the check held for the parent's state, not the daemon's — true of `cargo test` from that shell, and possibly of CI's agent. (3) The row above and `harden_process`'s doc named the top-level filter as the mechanism and said removing it writes a dump; Rick's controls at `05e2b73cc9`, each a local edit run through a launcher that cleared the error mode: filter removed, no dump; `SetErrorMode` removed, no dump; both removed, a dump and an `Application Error` 1000 event for the fault and the overflow. Each line closes the path on its own. (4) `panic_hook`'s doc said `abort`'s `__fastfail` "reaches the kernel and WER without passing any filter", so a `LocalDumps` policy would write the dump; a hook changed to call `abort()` under the daemon's hardening ended with `0xC0000409` and wrote no dump, while an unhardened `abort()` program wrote one. A fast-fail passes no filter, so the error-mode flag is what kept it out. Found by Rick's second Windows run of #1254 (2026-11-02; raw logs in `shekyl-dev`, `data/pr1254-windows/2026-11-02-rerun/`) | fixed in the Rust-binary PR: every child of `tests/dc_q21_a_fault_ends_with_its_code.rs` calls `SetErrorMode(0)` before anything else and reports the mode it inherited (the parent asserts the report); the test sets a per-application `LocalDumps` policy for its own binary (`HKLM\…\LocalDumps\<test binary>`, 64-bit view, `DumpFolder` a scratch directory, `DumpCount` 16, `DumpType` 1), shared by the tests of one run and deleted by the last to finish, and refuses with the reason when `HKLM` is not writable (an elevated session; CI's runner is one); before any hardened child runs, an unhardened **control** child faults and must leave `<exe>.<pid>.dmp` in that folder, else the run fails as "WER is not reacting" (rule 47); the hardened children's "no dump" reads the same folder. `harden_process`'s doc records both lines as each sufficient, the filter as the documented contract the property rests on and the error-mode flag as kept for its documented job (no dialog) with the dump suppression observed, not promised, and process-wide state any library can reset; `panic_hook`'s doc and the guide say what the fast-fail control showed. The test's red is both Windows lines gone; one gone stays green, and the doc says so. Shown on Windows by Rick's third run (2026-11-02, at `a9fe0e62ed`): as admin, the control wrote its dump to the scratch folder and 4 of 4 passed; with both lines removed locally, the fault and the overflow each failed on a dump and the control and the panic passed; without admin rights the test refused with its reason; no `LocalDumps` key or dump left behind either way. That run also found the refusal poisoned the shared policy lock, so only the first test said why — the lock is recovered (`PoisonError::into_inner`) and every test retries and reports the reason. Falsifier: `rg -c "clear_inherited_error_mode\(\)" rust/shekyl-process/tests/dc_q21_a_fault_ends_with_its_code.rs` → 5 (the definition and four children); `rg -c prove_wer_reacts` there → 2; `rg -n "reaches the kernel and WER" rust/shekyl-ffi` → 0 |
| DC-F45 | `shekyl-daemon-rpc`'s `bind::tests::loopback_binds` failed on Windows every time: `[::ffff:127.0.0.1]:0` refused with `WSAEADDRNOTAVAIL` (10049). A bind to an IPv4-mapped address needs a dual-stack IPv6 socket; Linux opens one by default and Windows and FreeBSD default to `IPV6_V6ONLY`, so the test — and an operator's `rpc-bind-ip ::ffff:127.0.0.1` — held on Linux alone. `listen_addrs` already treated the mapped spelling as the same socket as `127.0.0.1` (and said the kernel would answer the second with `EADDRINUSE`, which was Linux's behaviour described as the rule). This test blocked the MSVC job's DC-F39 step. Found by Rick's second Windows run of #1254 (2026-11-02) | fixed in the Rust-binary PR (`a58291608c`): `bind_listener` binds `addr.ip().to_canonical()`, so a mapped IPv4 address binds as the IPv4 socket it names on every platform and `local_addr` reports it; the test pins the address each spelling comes back as (`::ffff:127.0.0.1` → `127.0.0.1`). Falsifier: `rg -c "to_canonical\(\), addr.port" rust/shekyl-daemon-rpc/src/bind.rs` → 1; `cargo test -p shekyl-daemon-rpc --lib bind::` green on Windows (the MSVC job) |
| DC-F46 | `shekyl-cli`, `shekyl-wallet-rpc` and `shekyl-rpc-tunnel` call `harden_process` first, as `shekyld` does, and install no panic hook: on Windows a panic in any of them ends through `abort`'s `__fastfail`, which passes no top-level filter, so `harden_process`'s filter is not on that path and a fast-fail is kept from Windows Error Reporting by the process-wide error-mode flag alone, the line DC-F44 records as observed and not promised; on every OS the panic's line is the runtime's, which names no program and reaches no log. Only `shekyl-daemon`'s entry installed the hook (`rust/shekyl-daemon/src/lib.rs`). Found while bringing the GUI wallet under the same hardening (shekyl-gui-wallet #104; Rick, 2026-12-05) | fixed: `shekyl_process::start(program)` hardens and then installs the hook, whose line starts with `program`; it is the hook's one installer, and the first statement of `shekyld`, `shekyl-cli`, `shekyl-wallet-rpc`, `shekyl-rpc-tunnel` and the GUI wallet. The hook's log target stays `daemon`, the process subsystem every program's `log-category` lists, and `shekyld`'s line is unchanged. Checks: `rust/shekyl-process/tests/dc_q21_a_fault_ends_by_signal.rs` (a panic after `start` writes the line naming the program; red when `start` does not install the hook) and `dc_q21_a_fault_ends_with_its_code.rs` (the panic child ends under `start` with `0xC0000409` and no dump); the binaries' `process_hardening.rs` hold `start` as their first statement. Falsifier: `rg -n 'harden::harden_process\(\)' rust --glob '!rust/shekyl-process/**'` → 0 |

---

## 12. What this round examined and did not find

Examined with nothing to report: the Windows installer passes no daemon
flags; no CI workflow launches the daemon with flags; no environment read
in `src/daemon`, `src/p2p` or `src/rpc` beyond §4.2; no script in this
repository, the GUI or `shekyl-dev` passes `block-rate-notify`;
`shekyl-chain-replay` spawns no daemon. Not examined: the GUI's settings
screen, the mobile wallet, the stressnet harness's own configuration.

---

## 13. Instructions to the implementing agent

Written for the agent that lands the cutover. Read rules 00, 06, 08, 17, 119, `RULE_20_RUST_VS_CPP`, 22, 23, 125, 126, 35, 36, `RULE_40_FFI_DISCIPLINE`, 45,
47, 50, 171, 82, 83, 90, 194 and 95, and `INPUT_GRAMMAR.md`, before the first
commit.

1. **Preconditions.** PR-3 is on `dev`. The runtime requests are
   `RPC_CHANNEL.md` §6.4's (RT-O23…RT-O27), ruled 2026-10-14. Stop and ask if any is not
   true.
2. **Worktree and branch.** One worktree off `dev`; stage explicit paths;
   push each commit to the open PR after merging `dev`; no attribution
   trailers or footers.
3. **Pre-flight first** (§9), recorded before any production commit.
4. **Commit order, every commit building:** (a) the daemon's table in
   `shekyl-options` terms, the parse, the file checks, the sections, the
   lock and the marker, with a test for every §6 row; (b) the Rust
   `main()` and its one signal owner, logging in Rust, the announcements,
   the snapshot and its field-count gate, the remnant's `run(snapshot)` and
   `stop()` pair, `noexcept` and exception-catching; (c) every Rust owner
   reading its section, the one RPC start, every configuration parameter
   removed from every start function, the FFI header and its signature gate
   green; (d) the runtime handlers of §2.7 and the notify runner of §2.10; (e) every §4.2 deletion, with
   its before and after counts in the commit message; (f) every launcher,
   the generated documentation and its gate, and the Windows smoke job's
   cutover cases and its script's edit (§5.2); (g) the index and FOLLOWUPS
   rows of §10.
5. **No new daemon option in C++.** A value C++ needs reaches it through
   the snapshot, or not at all.
6. **Names come from `INPUT_GRAMMAR.md`.** A name the table lacks is a row
   brought to the maintainer, never a local choice (rule 83).
7. **Gates before done:** `cargo fmt --check`, `cargo clippy --all-targets
   -- -D warnings`, the workspace tests excluding the RandomX differential
   crate, the C++ unit tests, every docs gate, the grammar gate, the FFI
   signature gate, and (until its deletion on 2026-11-05) the dial-path
   freeze gate's state recorded, run on a fresh checkout of the pushed SHA.
8. **Rule 37.** Never name a Foundation host; the `shekyl-dev` change is a
   separate change under its own authorisation.
9. **Stop and ask** if a §4.2 before-count is zero, if a §5.1 launcher is
   missing, if the grammar table lacks a row the sections need, or if a C++
   reader of configuration survives that is not in §2.9.
