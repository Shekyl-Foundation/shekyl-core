# Secret storage — locked, dump-excluded pages for the long-lived secrets (`LS-`, `SSR-`)

**Status:** RULED — Round 0 (rule 126) posed 2026-12-28 and ruled by Rick
on 2026-12-29: `LS-Q1`…`LS-Q9`, each with the conditions recorded in its
section (§3–§10). Rick's brief of 2026-12-28 ruled the scope (`LS-R1`…`LS-R3`,
§1), and §12's items were ruled on 2026-12-28 and 2026-12-29. The build
starts with the `shekyl-locked-pages` crate's PR (`LS-Q1`, §15), opened as
a draft. The daemon's inbound bound was ruled the same day (§4), and later
that day, after a wargame of growth, Rick amended `LS-Q2` and `LS-Q3`: the
arena does not grow, a custody half's slots are planned with spares, the
sent transactions' keys leave memory, and a full arena is a path of its
own (§4, §5). On 2027-01-01 Rick ruled the spare count (32) and what a custody
half that lost its state plans for (§4), and where the tunnel's lock check
runs (§8).
The earlier round's ids stay here (§14): `SSR-R1` is retired into `LS-R2`,
`SSR-R2` (rule 44's decoder gate) follows this work, `SSR-Q3` is answered
and built, `SSR-Q4` stays open.

**Read at:** dev `0de9c2be3e`, later than the brief's `8d44a89028`. Every
`path:N` is at that commit, relative to `rust/` unless it names `docs/` or
`.cursor/`. Where the brief and the code disagree, the code wins; §12 lists
each place.

## 1. Ruled scope (Rick, 2026-12-28)

- **`LS-R1` — Linux, now.** Each staking-service half's systemd unit carries
  `MemorySwapMax=0` and no memory limit of its own (STS-F29). It is written
  with the units, in the staking service's slice 5
  (`STAKING_SERVICE.md` §8; recorded there as STS-Q7's ruling).
- **`LS-R2` — every platform, before genesis.** A long-lived secret lives in
  storage that is locked out of swap and excluded from core dumps, and it
  gets that by being held in one shared type. No caller calls an OS
  function for it. Rule 135 already says this; nothing implements it.
- **`LS-R3` — the keystore slice is corrected.** STS-Q7 and
  `STAKING_SERVICE.md` §8 slice 4 say `LS-R1` and `LS-R2`; locking is not
  slice 4's. Done in #2111.

**macOS (Rick, 2026-12-28).** `LS-R2` is not met on macOS until its lock
limit, its dump exclusion and the 16 KiB page's counts are measured. The
build owes them (§13).

**Out of scope, and stated so (`LS-R2` does not reach them).** A host's
hibernation image, a hypervisor's snapshot or live migration of a guest's
memory, and an operator's choice of encrypted swap. Locked pages are still
written into a hibernation image and a snapshot. What `LS-R2` buys is that a
running program's secret never goes to swap and never into a core dump the
program writes.

## 2. What the code has today

- **Process hardening** (`shekyl-process/src/harden.rs:104`,
  `harden_process`), the first statement of every binary: `RLIMIT_CORE` 0 on
  every Unix; `PR_SET_DUMPABLE` 0 on Linux; `PROC_TRACE_CTL_DISABLE` on
  FreeBSD, which also writes no core; on macOS the core limit only; on
  Windows an unhandled-exception filter that ends the process before Windows
  Error Reporting's fault path, plus `SEM_NOGPFAULTERRORBOX`. This is the dump
  half of the requirement at process scope. Nothing in the tree locks a page
  or excludes one from a dump: no `mlock`, `VirtualLock`, `MADV_DONTDUMP` or
  `MADV_NOCORE` call exists.
- **`HeapSecret<N>`** (`shekyl-heap-secret/src/lib.rs:41`): a
  `Box<[u8; N]>` wiped on drop, with `zeroed`, `copied_from`, `as_array`,
  `as_array_mut` and no `Deref`. The crate root is `#![deny(unsafe_code)]`.
  It is the nearest thing to the shared type `LS-R2` names: a stable heap
  address that does not move with its owner.
- **Rule 145** already lists memory locking among the OS calls that may
  carry `unsafe`, item- or module-scoped with a `// SAFETY:` comment
  (`.cursor/rules/145-rust-lint-checks-core.mdc`). Crates that carry it
  today: `shekyl-win-sec`, `shekyl-process`, `shekyl-tor-control-client`,
  `shekyl-pow-randomx`, `shekyl-daemon-config`, `shekyl-chain-store` and
  seven more.
- **The lock file** has `libc` 0.2.191, `nix` 0.29, `rustix` 1.1.6,
  `windows-sys` 0.52/0.59/0.60/0.61 and `zeroize` 1.9.2; no `memsec`.

### 2.1 The inventory (`LS-Q7`'s deliverable)

[`docs/ci/inline-secret-fields.tsv`](../ci/inline-secret-fields.tsv) lists
every non-test field whose type holds secret bytes inline: 264 fields, each
with its type, whether a release binary links it, and how long its holder
keeps it. A `syn` walk of each workspace crate from its root found 251 (an
item is test-only when its `cfg` cannot hold with `test` off); the last 13
rows, each marked in its holder column, were added by hand for fields the
walk cannot see (§10: a macro's fields, foreign secret types, and fields
typed by a generic or associated scalar). Each lifetime was read from the holder in the
code, and every `long` row's anchor was checked at the read commit.

| lifetime | fields | in a release binary |
| --- | --- | --- |
| long | 60 | 51 (49 in both the core and GUI releases, 2 core only) |
| one-computation | 120 | |
| public | 72 | |
| private-data (the person's, not key material) | 9 | |
| unsure (no production holder yet) | 3 | |

The long-lived holders, by what holds them:

- **The wallet, for its open life.** The key actor's `LocalKeys`
  (`engine/local_keys.rs:120`, held in `KeyActor.local`, `key_actor.rs:114`)
  holds `AllKeysBlob` (spend, view, ML-KEM decapsulation key) **and** a
  scanner with its own copies of the view scalar, the X25519 key, the ML-KEM
  key as bytes and again parsed, and the spend secret
  (`shekyl-scanner/src/view_pair.rs:33`, `scan.rs:775`): the ML-KEM key is
  held three times. `WalletFile.opened_keys` (`shekyl-engine-file/src/handle.rs:322`)
  keeps the wallet's 32-byte seed (`cap_content`) and the file key for the
  session, and `wrap_key_region_2` beside it; `Engine.state_wrap_key`
  (`engine/sealing_keys.rs:25`).
- **The wallet, growing.** One `StoredTxKey` per sent transaction, sealed
  in the key actor's own file `<name>.wallet.txkeys`
  (`shekyl-engine-file/src/tx_key_store.rs`), kept for outbound proofs and
  never resident: a proof opens the one it needs and drops it. One `TxKey`
  per transaction pending (`engine/transfer/types.rs:190`).
- **Each persona the stake actor holds** (`stake_engine/actor.rs:45`,
  `held: BTreeMap<PSlot, HeldPersona>`): `PersonaCustodyKeys`
  (`shekyl-crypto-pq/src/archival_p_halves.rs:604`): spend, view, ML-KEM,
  two `HybridSecretKey`s (Ed25519 + ML-DSA-65) and the release seed; and
  `PersonaServingKeys` (`:557`): the receipt key (Ed25519 + FN-DSA-1024) and
  the onion key. The one serving slot also holds a decoded receipt signer,
  `FnDsaHybridSigner` (`fn_dsa_hybrid/signer.rs:70`).
- **Each connection.** The Noise session keys (`shekyl-noise/src/direction.rs:66`,
  `classed.rs:258`), rekeyed every 1,000 nonces, for the connection's life;
  the channel's static keypair (`shekyl-rpc-channel/src/identity.rs:29`).
- **A process's life.** The daemon's onion key
  (`shekyl-onion-key/src/lib.rs:154`), the operator's SOCKS credential
  (`shekyl-options/src/kind/mod.rs:191`, `shekyl-socks/src/lib.rs:78`),
  wallet-rpc's Basic credential (`shekyl-wallet-rpc/src/auth.rs:39`), the
  body store's key (`shekyl-p-store/src/store.rs:64`).
- **A multisig wallet's ceremony**, across the waits on other members: the
  FROST share, the held nonce and SAL parameters, the commitment masks
  (`shekyl-fcmp/src/frost_sal.rs:438`, `shekyl-frost/src/sign.rs:97`,
  `shekyl-dkg/src/lib.rs:249`). No engine code holds a `HeldNonceStore`
  yet; these follow the documented design.

### 2.2 The measurements (2026-12-28)

A throwaway probe (never committed) on each platform read the page size and
the lock limit, locked one page and read it back, then locked pages one at a
time until the kernel refused.

| platform | page | lock limit as found | as a service | dump exclusion read back |
| --- | --- | --- | --- | --- |
| Linux: Debian 13 (6.12, systemd 257); Ubuntu 26.04 (7.0, systemd 259); Ubuntu 24.04 (6.8, systemd 255), the Pi 4 included | 4,096 | 8 MiB on Debian and Ubuntu 26.04; 1–2 GiB in an Ubuntu 24.04 login session | 8 MiB under every systemd (`DefaultLimitMEMLOCK=8388608`): 2,047 pages past the first; `LimitMEMLOCK=64M` gives 16,383. `MemorySwapMax=0` does not change it | `madvise(MADV_DONTDUMP)`: smaps `VmFlags` `dd`; a locked page shows `lo` and `Locked: 4 kB`, `VmLck` in status |
| FreeBSD 15.1 | 4,096 | 64 KiB for an account: 16 pages | `limits -C daemon` (as `rc.subr` starts a service): 128 MiB, 16,384 pages locked; `vm.max_user_wired` 3,227,141 | `madvise(MADV_NOCORE)` accepted |
| Windows Server 2025 | 4,096 | working set 204,800–1,413,120 B: 44 pages, then error 1453 | `SetProcessWorkingSetSize(64 MiB, 128 MiB)` succeeds without privilege, for a login account and for a virtual service account (`NT SERVICE\…`, a real service): 16,378 pages | not measured (`LS-Q5`) |
| macOS | owed (§13) | STS-F29: `mlock` without a limit, `mlockall` `ENOSYS` | owed (§13) | owed (§13) |

Locking costs 1–13 µs a page. **`memfd_secret`** is on by default on 6.8,
6.12 and 7.0. Its mapping shows `/secretmem (deleted)`, VmFlags `dd`, no
`lo`, `Locked: 0`. A 64 MiB `mmap` succeeds whatever the lock limit; the
pages are then written one at a time. Run as a system unit on each kernel
(6.8 on two hosts, 6.12, 7.0): under systemd's 8 MiB limit the 2,049th
page's fault kills the process with SIGBUS, and under `LimitMEMLOCK=64M`
all 16,384 pages are written. The same kernel at two limits moves the kill
point with the limit, so it is the limit, not the mapping's end.
`MADV_POPULATE_WRITE` is `EINVAL` on it. macOS is owed by the build (§13).

## 3. `LS-Q1` — where the locking code lives

**Problem.** Locking needs `unsafe` (`mmap`/`mlock`/`madvise`,
`VirtualAlloc`/`VirtualLock`). `shekyl-heap-secret` denies it at its root.
`LS-R2` wants one shared type, so the code sits under every long-lived
secret, in the GUI's graph as well as core's.

**Candidates.**
- (a) A module in `shekyl-heap-secret` with a module-scoped
  `#[allow(unsafe_code)]`. Rule 145 permits the scope; the crate's purpose
  changes from "a box that wipes" to "an allocator", and the root `deny`
  stops saying what the crate is.
- (b) A new crate, `shekyl-locked-pages`, that alone carries the OS calls,
  item-scoped with `// SAFETY:`, and offers a safe API; `HeapSecret` and the
  foreign-key holders are built on it. Rule 126: a new crate is its own
  change, so it lands as its own PR before the types move onto it.
- (c) `memsec` 0.7.0, read at source (rule 17): `_malloc` ignores
  `mlock`'s result (`alloc/mod.rs:172`), `mlock()` ignores `madvise`'s,
  `mprotect` results are ignored, macOS and Windows have no dump exclusion,
  the `memfd_secret` path ignores `ftruncate`; it pins `windows-sys` 0.45
  (a fifth version), `getrandom` 0.2 with `unwrap`, and `static mut`; and
  every allocation is three guard and metadata pages plus the payload, 16
  KiB of address for a 32-byte secret. It fails `LS-R2` silently, which is
  worse than not having it.
- libsodium is a C library; rule 125 rules it out.

**RULED (Rick, 2026-12-29): (b).** A new crate, `shekyl-locked-pages`, alone
makes the OS calls, and `HeapSecret` is built on it. It lands in its own PR,
before any type moves onto it. It keeps one owner for every OS call of this
kind and leaves `HeapSecret`'s contract unchanged; the cost is one crate and
its PR, and `shekyl-heap-secret` takes one dependency.

## 4. `LS-Q2` — one page per secret, or one locked arena

**Problem.** A page is the unit the kernel locks and the platforms' default
limits are small. Counted from §2.1's holders (each secret type one
allocation; the decoded FN-DSA-1024 key is 118,640 bytes, an ML-KEM-768
decapsulation key is 2,400, parsed or as bytes, an ML-DSA-65 key decoded 17,536, read by
`size_of` at the workspace's pins):

| holder | secrets | bytes | 4 KiB pages: one per secret | arena | 16 KiB pages: one per secret | arena |
| --- | --- | --- | --- | --- | --- | --- |
| the wallet, fixed | 12 | 7,488 | 12 | 2 | 12 | 1 |
| the daemon channel and one session | 8 | 2,624 | 8 | 1 | 8 | 1 |
| one held persona's custody keys | 8 | 10,624 | 8 | 3 | 8 | 1 |
| one held persona's serving keys | 3 | 2,465 | 3 | 1 | 3 | 1 |
| the live receipt signer | 2 | 118,672 | 30 | 29 | 9 | 8 |
| 100 sent transactions' stored keys | 100 | 3,200 | 100 | 1 | 100 | 1 |
| the daemon, fixed: the channel's static keys, the onion key, the SOCKS credential | 6 | at most 3,261 | 6 | 1 | 6 | 1 |
| one P2P connection's Noise session (two directions, a chaining and a cipher key each) | 4 | 128 | 4 | — | 4 | — |
| one RPC channel session (the same, and a header key each way) | 6 | 192 | 6 | — | 6 | — |

Whole processes, 4 KiB pages:

| process | one per secret | arena | limit as found |
| --- | --- | --- | --- |
| desk wallet, no persona, 1,000 sent | 1,020 | 11 | Windows 44, FreeBSD 16, Linux login 2,048 (8 MiB) |
| desk wallet, one serving persona, 100 sent (until slice 7) | 161 | 36 | same |
| desk wallet, 8 personas, 1,000 sent (until slice 7) | 1,138 | 65 | same |
| custody half, 260 slots | 2,088 | 676 | Linux unit 2,048 (8 MiB) |
| custody half, 1,000 slots | 8,008 | 2,595 | Linux unit 2,048 (8 MiB) |
| serving half, 1,000 slots, one live | 3,039 | 632 | Linux unit 2,048 (8 MiB) |
| `shekyld` under the Linux unit's default lock limit: 24 outbound and at most 65,440 inbound P2P connections (the arena's bound, §4), 25 + 4 RPC channel sessions | 262,036 | 2,048 (16 KiB: 512) | Linux unit 2,048 (8 MiB) |

The desk-wallet persona rows end with slice 7 (`STAKING_SERVICE.md` §8):
from then a wallet holds no persona, and the staking halves do.

**`shekyld`'s caps.** The outbound degree is a protocol constant, 12 on
each connector: clearnet takes `P2P_DEFAULT_OUT_PEERS` and Tor
`MIN_PROVISIONED_OUT_PEERS` (`shekyl-transport-layer/src/profile.rs`), so 24
with both. The RPC side takes `rpc-connections-max` (25 by default) and 4
reserved slots (`RESERVED_SLOTS`, `SESSIONS_PER_CLIENT`). The SOCKS fields
are bounded by SOCKS5's 255 bytes each; the body store's key is the serving
engine's, not `shekyld`'s. The lane reads the daemon's fixed secrets as
everything but its inbound sessions: the channel's static keys, the onion
key, the SOCKS credential, the 24 outbound sessions and the RPC sessions at
the configured `rpc-connections-max` plus 4. At the default 25 that is
11,901 bytes, 3 arena pages; the sizing reads the configured value, since
the operator sets it.

**The inbound bound. RULED (Rick, 2026-12-29).** Locked memory is a second
input to `InboundCeiling`. The inbound safety bound is the smaller of the
descriptor headroom (the process's descriptor limit less what it already
holds, `shekyl-peer-policy/src/inbound_ceiling.rs`) and the sessions the
arena can hold.
- The daemon's fixed secrets must fit the lock limit, or it refuses to
  start (`LS-Q3`).
- Inbound sessions get the lockable pages that remain. The arena is sized
  to that at start and never grown.
- Where the lock limit is the process's own to set (Windows) or is
  unlimited, a program constant caps the session region: 65,536 sessions.
  Every `UnboundedReason` path is bounded by that constant, and
  `inbound_ceiling.rs`'s design note says so, in the PR that adds the
  second input.
- No operator setting (`IG-Q40` stands). The status names which input
  bound it.

Under a Linux unit's default 8 MiB (2,048 pages), the fixed secrets take
3 pages and the 2,045 that remain hold at most 65,440 inbound sessions at
128 bytes each, less whatever the arena's own layout takes, so the daemon
starts with that bound and does not refuse. Under the
unit's `LimitNOFILE=65536` the descriptor headroom is near the same figure,
and the smaller of the two binds. At the constant's 65,536 sessions the
arena is 8,400,509 bytes, 2,051 pages.

**Findings.** One page per secret exceeds the Windows default with a single
persona, and a custody half's slot count takes it past every default: a
search of the staking crates found no constant that caps the slots
(`STAKING_SERVICE.md`'s 32 is the bond watch's adoption step at each open,
not a cap). A 16 KiB page (Apple silicon) makes one page per secret four
times worse in bytes and leaves the arena's count of bytes where it is.
Under either shape the stored transaction keys are the one class that grows
with use, and a custody half's slots are the other.

**RULED (Rick, 2026-12-29): one locked arena per process**, a slab of fixed
size classes in locked, dump-excluded pages, mapped once at start, with
every long-lived secret type allocated from it. Cost: an allocator (size
classes, a free list wiped on free) and a path for an arena that is full
(`LS-Q3`).
- **A count the network drives** (the daemon's session keys, per peer) is
  sized at start from its connection cap and never grown on demand. For
  the daemon's inbound sessions that cap is the bound above.
- **The arena crate's PR carries:** guard pages at both ends of each
  mapping; no bookkeeping stored inside a live secret's slot; Miri in CI;
  and Crypto Audit's review.

**The arena does not grow. RULED (Rick, 2026-12-29), after a wargame of
growth.** It is mapped once at start, and the `shekyl-locked-pages`
crate's allocator is accepted as built. The reasons:
- the OS can refuse a growth as it can refuse the first lock, so growth
  adds to the path for a full arena and does not replace it;
- it moves a failure from start to the middle of a run;
- it enlarges the one crate with `unsafe` code that holds every key;
- with a fixed arena, nothing after start changes what the process has
  locked, and the daemon's inbound bound assumes that;
- a growing arena shows activity in the process's locked-memory total;
- on Windows it means raising the working set in the middle of a run.

Reopen on a class of secret that grows and can be neither moved out of
memory nor planned at start.

**A custody half's slots. RULED (Rick, 2026-12-29):** planned with
headroom, the slots it holds at start plus a spare count. A handoff past
the spares is refused, and the message says that a restart plans for it.
**The spare count is 32. RULED (Rick, 2027-01-01).** It is the bond
watch's adoption step at each open and rescan (`STAKING_SERVICE.md` §4.9),
so one open's adoptions fit without a restart. At about 2.6 arena pages a
slot (the 1,000-slot row above), 32 spares cost about 83 pages, 332 KiB
with 4 KiB pages.

**A custody half that lost its own state. RULED (Rick, 2027-01-01), built
in slice 5 (`STAKING_SERVICE.md` §8).** It starts holding no slots and is
handed every slot again (`STAKING_SERVICE.md` §4.9), and the install knows
no count that survives, so with spares alone it would take a restart for
each 32 slots. Instead:
- the wallet states its slot count each time it opens the channel;
- the half keeps that count as a record of its own (rule 48) and plans for
  the larger of it and the slots it holds, plus 32;
- a stated count above the current plan is recorded, and the half exits
  with a code its service manager restarts on, so it takes one restart, not
  one for each 32 slots;
- a stated count the half could not lock is refused when it is stated, and
  the plan it has stands.

**The stored transaction keys, a choice of their own.** The ledger's
`tx_meta.tx_keys` is held in memory while the wallet is open
(`WalletLedger.tx_meta`, `shekyl-engine-state/src/wallet_ledger.rs:240`),
so every `StoredTxKey` the wallet has ever made is resident. In the arena
they cost 32 bytes each, 128 a page. A desk wallet holds them, so the
limits that count are a desk wallet's: with no persona (3 fixed pages),
FreeBSD's 64 KiB login limit is passed at about 1,660 sends, and an 8 MiB
Linux login limit at about 261,000. Windows is not bounded by its default:
the arena raises its own working-set minimum (`LS-Q5`).
- (i) Keep them in the arena. No format change; the wallet's arena grows
  by a page per 128 sends.
- (ii) Keep them out of memory: the ledger loads without them and a proof
  reads the one it needs from disk, a persisted-format change:
  `TX_META_BLOCK_VERSION`'s bump (rule 142) and a row in rule 148's
  inventory.

**RULED (Rick, 2026-12-29): (ii), out of memory. The ruling for (i) is
reversed.** The ledger loads without the sent transactions' keys, and a
proof reads the one it needs from the file. The wallet's arena holds only
the keys of transactions still pending. The reason: `shekyl-wallet-rpc` is
a service and refuses to run without its lock (`LS-Q3`), and a busy one
passes the default 8 MiB at about 261,000 sends under either arena design.
- **Where they are (Rick, 2026-12-29):** a file of their own beside the
  wallet, `<name>.wallet.txkeys`, written only by the key actor
  (`engine/key_actor/tx_keys.rs`), not a block in the wallet file. Each
  send appends one sealed record and syncs once, before the send's record
  and before the bytes leave; the file never drops a record. Its seal key
  derives from the seed and the network, so a wallet restored from its
  seed reads its old file. A proof finds its record by a keyed lookup tag,
  opens the key, checks it makes the transaction's public key, and drops
  it; there is no resident index. The format and its threat are
  `WALLET_FILE_FORMAT_V1.md` §3.1.
- **Cost accepted:** `TX_META_BLOCK_VERSION` 4, which deletes the keys
  from the ledger (rule 142), and the file's row in rule 148's inventory
  (`file/wallet/txkeys`). No migration code.

## 5. `LS-Q3` — when the lock is refused

**Problem.** `mlock`, `VirtualLock` or the dump advice can be refused at
start (a limit too small), and a running arena can be full (a secret asked
for past what start planned; the arena does not grow, `LS-Q2`). Rule 82:
the person or operator who sees the failure must be able to act on it.

**Service (a staking half, `shekyld`, wallet-rpc, the tunnel).** The
operator can act: the install writes the limit (`LimitMEMLOCK=` sized from
the slots it installs, the `daemon` login class on FreeBSD, the working-set
minimum on Windows). **Pick: refuse to start**, with an alarm naming the
limit found and the size needed. **When the arena is full**: refuse the
new slot, with the same alarm; the slots already held keep serving.
Running unlocked would be a silent downgrade a monitor cannot see.

**RULED (Rick, 2026-12-29): as picked, for both.** The desk wallet's
warning stays in the status read for as long as it is true; it is not shown
once and dismissed.

**Desk wallet (`shekyl-cli`, the GUI).** The person cannot raise a
kernel limit, and refusing to open their wallet strands their money.
**Pick: run unlocked and say so**, at open and in the status read for as
long as it is true
("Your keys are not protected from swap on this computer: …"), with the
size needed, and lock again at the next start that can. The dump half does
not depend on the limit (`harden_process` holds it at process scope), so
only the swap half is ever lost. **When the arena is full** (a pending
transaction's key past the plan; a persona added, until slice 7): it holds
that one secret in ordinary memory and says so in the status read, for as
long as it holds it.
Cost: a status field and two sentences (rule 81: no protocol words; the
GUI half words them).

**RULED (Rick, 2026-12-29), the full arena:** for a service, refuse the
new slot; for a desk wallet, hold that one secret in ordinary memory and
say so in the status read. The next change after the crate, the one that
moves the secret types onto the arena, records each secret held in ordinary
memory, so that the status read stays true.

## 6. `LS-Q4` — `memfd_secret` on Linux

**Findings.** It removes the pages from the kernel's direct map, which
`mlock` does not. Against that:
- While any process holds one, the host cannot hibernate
  (`mm/secretmem.c` `secretmem_active()`; `kernel/power/hibernate.c`
  `hibernation_available()` returns false and `hibernate()` refuses). For a
  desk wallet that is a laptop that silently stops hibernating while the
  wallet is open (rule 82).
- The v6.12 and v7.0 tags' source charges the lock limit at `mmap` and
  refuses with `-EAGAIN`. The shipped kernels measured (6.8, 6.12.117, 7.0)
  behave otherwise: the `mmap` succeeds and the first page past the limit
  kills the process with SIGBUS at its fault (§2.2). Observed; the cause is
  not established. A design on it must survive both, and pre-fault every
  page in a way that cannot kill the process.
- systemd's `@system-service` filter omits it (§8), so a unit that uses
  that filter must name it.
- A fork inherits a shared mapping; the source sets neither `VM_DONTCOPY`
  nor `VM_WIPEONFORK`.

**RULED (Rick, 2026-12-29): not now**, for two reasons:
- `mlock` + `MADV_DONTDUMP` meets `LS-R2`, and direct-map removal is beyond
  it;
- a Linux-only mechanism gives Linux and Windows different guarantees for
  the same wallet.

Reopen when a threat in scope reads kernel memory, the limit behaviour is
measured and explained on every supported kernel, and the reopening says
what the other platforms get. The crate is shaped so that another kind of
backing memory can be added without changing its users.

## 7. `LS-Q5` — Windows: `VirtualLock` under a virtual service account

**Findings.** A process may lock no more than its working-set minimum less
a few pages: 44 pages by default. `SetProcessWorkingSetSize` raised it to
64 MiB without privilege for a login account and for a virtual service
account running as a real SCM service, and 16,378 pages locked. Windows has
no per-page core-dump bit; `harden_process`'s filter ends a fault before
Windows Error Reporting writes, and `WerRegisterExcludedMemoryBlock`
excludes a block from a WER report.

**RULED (Rick, 2026-12-29): as picked.** The arena raises the working-set
minimum at start, locks with `VirtualLock`, and registers its body with
`WerRegisterExcludedMemoryBlock`. The minimum is the arena's size (sized as
`LS-Q2`) plus a stated margin, not a round figure.

**The crash dump. RULED (Rick, 2026-12-29), on §15's read-back.** The
registration keeps the body out of the reports Windows Error Reporting
sends, and only those: a `LocalDumps` full dump held a marker from a slot.
So the dump step reads the controls that decide a dump, and succeeds only
when both hold:

- **The process is hardened:** the error mode `harden_process` sets
  (`SEM_FAILCRITICALERRORS`, `SEM_NOGPFAULTERRORBOX`,
  `SEM_NOOPENFILEERRORBOX`) reads back. A program calls
  `shekyl_process::start` before the arena's `start`.
- **No `LocalDumps` policy in force would capture the arena.** The step
  reads `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps`
  in the 64-bit view: the global values, then the subkey named for the
  program's file, whose values override the global ones one by one. No key
  passes. `DumpType` 1, or none, passes, on what was observed (§15) and
  under its reopen condition. `DumpType` 2 fails. `DumpType` 0
  would pass only with `CustomDumpFlags` shown not to capture private
  memory; none has been shown, so it fails. Any other value fails, and so
  does a policy that cannot be read.

On failure `LS-Q3` applies: a service refuses to start, and a desk wallet
opens and reports itself unprotected. The refusal names the key and the
fix: `DumpType` 1 in the program's own subkey. Nothing in Shekyl creates
that subkey: where no policy exists, creating one turns collection on
(`DC-F38`). `WerAddExcludedApplication` is not used (`DC-F38`).

The policy is read when the arena starts. One set later is not seen until
the next start. An administrator's other dump tools (a debugger, a dump
taken by hand) are outside this check.

## 8. `LS-Q9` — `shekyld`, wallet-rpc and the tunnel's units

**Findings** (`contrib/packaging/linux/`). None sets `MemorySwapMax=` or
`LimitMEMLOCK=`. `shekyl-rpc-tunnel.service` sets
`SystemCallFilter=@system-service`. That set includes `@memlock` (`mlock`,
`mlock2`, `mlockall`, `munlock`, `munlockall`) and `madvise`, so a locking
type can lock its pages there and mark them out of core dumps. It does not
include `memfd_secret`, by name or through any set it names (§6).
wallet-rpc's unit is a user unit (`%h`, `%t`), where `MemorySwapMax=` needs
the memory controller delegated to the user's manager. macOS's
`org.shekyl.shekyld.plist` sets only file limits.

**The first finding was wrong.** This section first said that on systemd
257 `@system-service` omits `@memlock`, so that a locking type's first
`mlock` under the tunnel's unit would get the filter's default action and
kill the process; the tunnel's first ruling rested on it. The set includes
`@memlock`. That was established from systemd's own source, the
`SYSCALL_FILTER_SET_SYSTEM_SERVICE` entry of `src/shared/seccomp-util.c` at
v240, v251 and v255, each of which names `@memlock`, and from
`systemd-analyze syscall-filter @system-service` on systemd 257, which lists
it.

**RULED (Rick, 2026-12-29), per unit:**
- **The tunnel: no change.** Its first ruling, that the filter adds
  `@memlock` in the arena's PR, is withdrawn with the finding it rested on:
  `@system-service` already includes `@memlock`. In its place: where the
  tunnel's unit is exercised, a process under the unit's real
  `SystemCallFilter` locks a page and reads it back as locked.
  **Where that runs. RULED (Rick, 2027-01-01): both places.** On systemd
  251, in the real-systemd install run owed on #2111. And in CI, a step of
  an existing Linux job, run when `contrib/packaging/` changes:
  `scripts/ci/check_unit_filter_locks.py` in docs-gates. It reads each
  filtered unit's `SystemCall*` settings from its file, runs a probe under
  them as a dynamic user (`systemd-run`) that makes every libc call the
  arena makes on Linux (`sysconf`, `getrlimit`, `mmap`, `mprotect`,
  `mlock`, `madvise`, `munlock`, `munmap`) and reads its page back from
  `/proc/self/smaps` as locked, out of core dumps and wiped on fork, and
  runs it again without `@memlock`, which must refuse `mlock`.
  **The probe's calls are the arena's. RULED (Rick, 2027-01-01).** The
  check reads the `libc::` calls a Linux build of
  `shekyl-locked-pages/src/os/unix.rs` compiles and fails, naming the
  difference, when they are not the probe's; a change to that file runs
  it, and its self-test plants a call the probe lacks.
- **wallet-rpc: yes**, once the setting is read back in a user unit on
  systemd 255 (the floor). If it needs the memory controller delegated to
  the user's manager, the docs say so.
- **`shekyld`: held** until its resident memory is measured on a Pi 4 with
  swap off, under sync and under load, since its cache can no longer page
  out. Rick rules on the number.

## 9. `LS-Q6` — keys expanded from a seed

**Problem.** Several long-lived keys are expansions of a seed. Holding the
seed and expanding at each use shrinks what is locked; holding the
expanded key costs pages.

**Measured at the floor** (Raspberry Pi 4, median of 200, twice, three
minutes apart; the workspace's pins; seeds expanded as `shekyl-crypto-pq`
does; built with a plain release profile, without the workspace's
`overflow-checks = true`, so a release binary's figures may differ
slightly):

| key | expand the seed and use | decode stored bytes and use | held | where it runs |
| --- | --- | --- | --- | --- |
| ML-DSA-65 sign | 2.43–2.85 ms (expansion 0.67) | 1.93–2.32 ms | 1.74–1.77 ms | a transaction's or bond's signature |
| FN-DSA-1024 sign | 169 ms | 1.87 ms | 1.42 ms | a receipt per request served |
| Ed25519 sign | 0.18 ms | — | 0.09 ms | each hybrid signature's classical half |
| ML-KEM-768 decapsulate | 0.38 ms | 0.22 ms | 0.22 ms | every candidate output the scan reads |

**RULED (Rick, 2026-12-29): expanded keys are held in the arena; nothing is
expanded at use.** For each foreign secret type the docs state whether it is
fully inline or owns memory of its own, and the gate (`LS-Q8`) carries the
answer per type. One that owns memory is kept encoded in the arena and
decoded at each use. The receipt signer is held decoded only if its type is
shown fully inline.

Read at the workspace's pins, every foreign secret type held long is fully
inline:

| type | crate | layout |
| --- | --- | --- |
| `SigningKey1024` | `fn-dsa-sign` 0.4.0 | fixed arrays: the key, its basis and its signing buffers (`src/lib.rs`) |
| `ml_kem_768::DecapsKey` | `fips203` 0.5.0 | `[u8; DK_LEN]` (`src/types.rs`) |
| `ml_dsa_65::PrivateKey` | `fips204` 0.5.2 | fixed arrays of `T([i32; 256])` (`src/types.rs`) |
| `SigningKey` | `ed25519-dalek` 2.2.0 | `[u8; 32]` and the public key |
| `StaticSecret` | `x25519-dalek` 2.0.1 | `[u8; 32]` |
| `Scalar` | `curve25519-dalek` 4.1.3 | `[u8; 32]` |

`size_of` at those pins agrees: the FN-DSA key is 118,640 bytes, the ML-DSA
key 17,536, the ML-KEM key 2,400. `shekyl-crypto-pq`'s `MlKemDecapsKey`
wraps `fips203`'s key, so it is inline too. So the receipt signer is held
decoded. Each of these types is built by value: its constructor returns
it, so a key can leave a copy on the stack on its way into its slot, in a
frame the caller cannot reach. That copy is outside the arena and is not
wiped: its bytes stay until the stack is reused. `harden_process` keeps it
out of a dump, and a service's `MemorySwapMax=0` out of swap. `shekyl-dkg`'s `ThresholdKeys` keeps
its core behind an `Arc` of its own; it is first-party, and the build moves
that allocation into the arena.

**The receipt signer's path into its slot (Rick, 2027-01-01: show the path
and state the limit).** As the code has it:

1. The encoded key is `ArchivalPKeys::receipt_sign_sk`
   (`shekyl-crypto-pq/src/archival_p_halves.rs:620`), an
   `FnDsaHybridSecretKey` whose Ed25519 and FN-DSA halves are each a
   `HeapSecret` (`shekyl-crypto-pq/src/fn_dsa_hybrid.rs:230`), made when
   the persona's bundle is derived (`archival_p_halves.rs:863`). From here
   on it is borrowed, never copied.
2. The persona's first receipt signature asks for the signer:
   `HeldPersona::sign_receipt_transcript`
   (`shekyl-engine-core/src/engine/stake_engine/types.rs:187`) passes
   `&keys.serving.receipt_sign_sk` to `HeldReceiptKey::signer_over`
   (`types.rs:196`), which calls `FnDsaHybridSigner::new` in the `NotBuilt`
   state only (`types.rs:299`).
3. `FnDsaHybridSigner::new` (`shekyl-crypto-pq/src/fn_dsa_hybrid/signer.rs:132`)
   copies the Ed25519 half from its heap buffer into a fresh `HeapSecret`
   (`signer.rs:135`), a byte copy between two heap buffers with no array on
   the stack, and decodes the FN-DSA half through `fn_dsa_decode_held`
   (`signer.rs:230`).
4. `fn_dsa_decode_held` first makes the slot, empty, in a frame of its own
   (`empty_key_slot`, `Box::new(None)`, `signer.rs:250`). Then
   `SigningKey1024::decode` returns the decoded key, an
   `Option<SigningKey1024>`, by value into the local `decoded`
   (`signer.rs:234`); `std::mem::swap` exchanges the local's bytes with the
   slot's (`signer.rs:235`), and the local, now holding the empty slot's
   bytes, is wiped over its whole length (`signer.rs:238`).
5. The signer, two pointers, moves into `HeldReceiptKey::Built`
   (`types.rs:300`); no key byte moves with it.

**The limit.** The one copy no wipe reaches is inside the crate.
`SigningKey1024::decode` (`fn-dsa-sign` 0.4.0) builds the key as a local of
its own frame, decodes the secret basis (`f`, `g`, `F`, `G`) into it,
expands it there and returns `Some(sk)`. Whether the compiler builds that
value straight into the caller's `decoded` is its choice and cannot be read
from the source, so a copy of the decoded key, up to 118,640 bytes, can
stay on that dead frame until the stack is reused. It is paid once per
signer, at the persona's first receipt signature, on the thread that signs
it. An arena slot (`Locked<Option<SigningKey1024>>`) takes the same path,
so moving the slot into the arena does not remove it. What covers it is
what covers a one-computation secret (below): `harden_process` keeps it out
of a dump and a service's `MemorySwapMax=0` out of swap. Removing it would
take a decode into a place the caller owns (`&mut` to the slot), which
`fn-dsa-sign` 0.4.0 does not offer.

**The reasoning.** FN-DSA's
expansion is 120 times its sign, on the serving path. ML-KEM's adds 77 % to
every decapsulation of a scan. ML-DSA's expansion is 0.67 ms, 38 % of a held sign,
on a signature rare enough to afford it, but it saves only 4 KiB a key,
and the arena makes pages cheap. The one real choice is the receipt signer: held decoded (29
pages, 1.42 ms) or held encoded and decoded at each sign (1 page, 1.87 ms,
+0.45 ms a receipt). It is held decoded: it is one per serving half, on the
hot path, and its type is fully inline.

**What stays outside, and what covers it (ruled to be stated).** The one-computation types
(§2.1's 120 rows: an output's secrets, a handshake's ephemerals, a release
seed between derivation and use) are not `LS-R2`'s. They are wiped on drop
(rule 35); `harden_process` keeps them out of a dump; `LS-R1`'s
`MemorySwapMax=0` keeps a service's out of swap on Linux; a desk wallet's
can reach swap for the length of one operation.

## 10. `LS-Q7` and `LS-Q8` — the inventory, and the gate that keeps it

**`LS-Q7`: RULED (Rick, 2026-12-29).** §2.1's file is accepted as the list
the build works from.

**`LS-Q8`: problem.** Without a gate the next long-lived field is held in a
plain box. **RULED (Rick, 2026-12-29): the gate as picked**, with three
additions:
- a PR that moves a row from long-lived to anything else says why in its
  description;
- the three `unsure` rows are resolved before the build ends;
- the wallet's ML-KEM key is held once, and the scanner borrows it (§2.1:
  it is held three times today).

The gate: a source scan (`syn`, the same walk) that fails on a
non-test field with an inline secret type whose (path, item.field) has no
row in the file, and on a row with no field; it asserts its subject (rule
47): the crate count walked and the row count are each above a floor, and
a `long` row whose type is not the arena's fails.

**What a field-type scan cannot see**, and what covers each:
- Key bytes in a plain `Vec<u8>` or `String`: `HybridSecretKey`'s two
  public `Vec<u8>` fields (`shekyl-crypto-pq/src/signature.rs:137`), the
  scanner's `Zeroizing<Vec<u8>>` ML-KEM copy (`view_pair.rs:39`),
  wallet-rpc's request structs' `String` passwords
  (`shekyl-wallet-rpc/src/lifecycle.rs:47`). The
  build converts these to fixed arrays or arena types; the scan then
  refuses `Zeroizing<Vec<u8>>`/`Zeroizing<String>` fields not in the file.
- Fields a macro writes: `PersonaServingSeeds` and `PersonaCustodySeeds`
  (`archival_p_halves.rs:142`, `:157`). The scan lists the macros that emit
  secret fields and reads their invocations.
- Foreign secret types, which name no array: `fn_dsa::SigningKey1024`
  (`DecodedFnDsaKey`, `signer.rs:92`), `ml_kem_768::DecapsKey` in the
  channel's `StaticKeypair` (`identity.rs:30`) and the handshake's
  ephemerals, `fips204` keys, `ed25519_dalek::SigningKey`,
  `x25519_dalek::StaticSecret`. Each is fully inline at the workspace's
  pins (§9). The scan names each foreign secret type with that answer, a
  pin bump re-reads it, and a field of one is a row like any other.
- Fields typed by a generic or associated scalar: `C::F` in
  `shekyl-dkg`'s `ThresholdKeys` (`scalar`, `offset`) and
  `<Ed25519 as Ciphersuite>::F` in `RerandomizedOutput`
  (`shekyl-fcmp-proofs/src/sal/mod.rs`), which name no secret type. The
  scan treats a field whose type is a type parameter's or a ciphersuite's
  `F` as one that needs a row, public or not.
- Fields the walk did not reach because they are in `AllKeysBlob`'s
  constructor-built fields and the persona key structs
  (`account.rs:407`, `:414`, `:423`; `archival_p_halves.rs:557`, `:604`):
  the walk saw their wrapper types; the file carries the wrapper's row.

## 11. What the GUI wallet and prism get

- **The GUI wallet** links `shekyl-crypto-pq`, `shekyl-engine-core`,
  `shekyl-engine-file`, `shekyl-scanner` and `shekyl-rpc-channel`: every
  long-lived secret of §2.1 marked `core+gui` (49) moves into the arena with
  no change of its own. It does **not** get: its own Tauri-side holders
  (`seed_phrase.rs:40` `WalletSeed`, `:45` `SeedBackup`, the session
  install's password, `engine_session/mod.rs:769`, each held for creation
  or install only); anything in the webview's JavaScript heap; the
  `LS-Q3` desk-wallet sentence, which its own words carry. And it must call
  `harden_process` first, which it does through `shekyl-process`.
- **prism** depends on no shekyl-core crate: it gets nothing. Its own
  `SecretSeed` (`prism-signer/src/lib.rs:51`) and `SecretInt` move to the
  arena crate before any prism key is used for real; prism's FOLLOWUPS
  carries that row (Rick, 2026-12-28).

## 12. Where the brief and the tree differ, and the rules

- **The counts.** The brief's per-crate `Zeroizing<[u8;N]>` counts
  (crypto-pq 61, noise 12, …) are fewer than the tree's at the read commit
  (crypto-pq 78, noise 19, multisig 10, engine-core 10, scanner 9, plus
  crates the brief does not list: chain-ingest 6, tx-builder 4,
  bundle-producer 3, …). Counting rule here: every occurrence of the type
  in non-test code (fields, signatures and locals), test-only decided by
  `cfg`; the inventory counts fields only (264: the walk's 251 and 13 by
  hand).
- **Rule 135's second bullet. RULED (Rick, 2026-12-28): it takes this
  text.** "**The long-lived secret types are held in locked storage.**
  Every long-lived secret type in every crate is allocated from
  `shekyl-locked-pages`' arena, which locks its pages (`mlock`;
  `VirtualLock` on Windows) and excludes them from core dumps
  (`MADV_DONTDUMP`, `MADV_NOCORE`, a WER exclusion) when it maps them. A
  caller gets the protection by holding the type, never by calling an OS
  function itself. `docs/ci/inline-secret-fields.tsv` names them." It
  replaces `SSR-R1`'s text, which had the types in `shekyl-crypto-pq` lock
  themselves at construction. The text names `LS-Q1`'s and `LS-Q2`'s
  rulings (a new crate, one arena; §3, §4).
- **Rule 135's binaries. RULED (Rick, 2026-12-29): rule 135 names no
  binary.** Its first bullet says every binary in the release matrix, and
  a gate reads `rust/xtask/matrix.toml`'s `binaries`. The staking halves
  are covered when they enter the matrix.
- **Rule 35's sentence. RULED (Rick, 2026-12-29).** Its OS-level bullet
  becomes: "**The long-lived secret types are held in locked storage.**
  Their bytes live in storage that is locked out of swap and excluded from
  core dumps when it is mapped. A caller gets the protection by holding
  the type, never by calling an OS function itself. Each repository's own
  rule names the storage and lists the types."
- **Where the rules change. RULED (Rick, 2026-12-28 and 2026-12-29).**
  Rules 35 and 135 and `ESTATE_MANIFEST` change in their own core PR,
  paired with the GUI wallet's and prism's PRs and merged with them. The
  three land after the `shekyl-locked-pages` crate's PR, not in this
  round's PR. Rule 35's copies are held to core `dev`'s manifest, so the
  GUI's and prism's PRs merge in the same hour as core's.
- **FOLLOWUPS** row "The long-lived secret types are not locked…" names
  `LS-R2` as its owner and the build, from the crate's PR, as its next step.
- **`memfd_secret`'s source and the shipped kernels** (`LS-Q4`).
- **prism. RULED (Rick, 2026-12-28): the brief's line is corrected.** The
  brief says the GUI wallet and prism hold secrets through these crates;
  prism's lock file has no shekyl-core crate (§11).

## 13. Evidence, and what the build brings

Round 0's evidence is the probe read-back above: smaps `Locked:` and the
`lo`/`dd` flags on Linux, the lock counts on FreeBSD and Windows, and the
floor's timings. The build brings tests per platform that read the arena's
pages back as locked and dump-excluded, each failing with the lock (or the
advice) removed. It owes macOS, without which `LS-R2` is not met there
(§1): the lock limit as found and as a service, the dump exclusion read
back, and §4's counts at a 16 KiB page.

## 14. The earlier round's ids (`SSR-`)

- `SSR-R1` — **RETIRED 2026-12-28 into `LS-R2`** (one shared type,
  every platform, before genesis). Its other clause, `x` from
  `derive_output_secrets` retiring the two `x = ho + b` rows of
  `docs/ci/secret-byte-locality.tsv`, stays as `SSR-Q4`.
- `SSR-R2` — rule 44's decoder gate, after this work. Unchanged.
- `SSR-Q1` — **RETIRED into `LS-Q7`** (which types are long-lived).
- `SSR-Q2` — **RETIRED into `LS-Q1`, `LS-Q2` and `LS-Q3`** (where the bytes
  live; what happens when locking fails).
- `SSR-Q3` — **Answered (R-21, Rick, 2026-11-15; built).**
  `shekyl_crypto_pq::TxKey` (`tx_key.rs`): the transaction's 32-byte seed
  behind a pointer, wiped on drop, never cloned or printed, with no
  accessor for its bytes; `StoredTxKey` is what the wallet keeps for
  outbound proofs and `DisclosedTxKey` what a proof publishes. No
  transaction-key row is left in the rule-36 inventory.
- `SSR-Q4` — **OPEN.** The `x = ho + b` call sites
  (`engine/local_keys.rs`, `stake_engine/helpers.rs`) against
  `derive_output_secrets`: what each needs that the function does not yet
  return. Not in Rick's brief; kept for the build.
- `SSR-Q5` — **RETIRED into §13** (the tests that observe the locking).

## 15. The crate: `shekyl-locked-pages` (rule 126)

The crate `LS-Q1` ruled, built to `LS-Q2`'s four conditions. Nothing links
it yet; `shekyl-heap-secret` moves onto it next, then each inventory row
(§2.1) moves onto that.

**One arena per process, sized at start.** `start(&Plan, OnRefusal)` makes
the process's arena once; a second call is `AlreadyStarted`. A `Plan`
counts every slot the process will hold, by length rounded up to 16 bytes.
A count the network drives is counted at its cap (`LS-Q2`), so the plan is
the process's whole demand: `Plan::need(&NEED, units)` counts a unit's
`Need` once for a fixed unit and at its cap for a counted one. After `start`
the arena maps, locks and grows nothing. `start` returns `Started`, the
only way to the arena: there is no call that finds the arena without it.
`Plan::locked_len` gives what a plan locks on this system, so the daemon's
inbound bound (§4) can be computed before the arena exists.

**Reservations (`LS-Q11`, `LS-Q12`).** A crate declares one unit's need as
a constant beside the unit's type: `Need::new("unit").bytes::<N>(count)`
for `HeapSecret<N>` slots and `.values::<T>(count)` for `Locked<T>` slots,
each entry keeping its type's name. Where a count enters the process, the
admitting code calls `Arena::reserve(&NEED)`. It takes every slot the unit
needs from the free lists, or none: lengths are checked under one lock,
then taken, so two admissions at once are each whole or refused. A refusal
is `Full`, naming the unit, the length short, the slots it needs, the
slots free and the slots the plan counted (0 for a length it never
counted), for the operator's message (rule 82). Handles are then drawn
from the reservation (`HeapSecret::zeroed_in`, `HeapSecret::copied_from_in`,
`Locked::new_in`) and a draw cannot fail. A draw past the reservation, of a
length it holds none of left, is a defect in the unit's `Need`: it panics
with the unit and the type, which ends the process under `panic = "abort"`.
A reservation dropped gives back what it did not draw, so a unit that
never completes leaves no slot taken once its handles drop.
`Reservation::undrawn` is the unit gate's read: a unit built against
exactly its need leaves 0.

**One mapping.** The arena is a guard page, the body and a guard page. The
guards have no access, so a run off either end of the body faults. Each
length's slots are one run inside the body, starting at a page, so §4's
per-row page counts are the arena's own. The body is:

- locked: `mlock`, or on Windows `VirtualLock` after the working-set
  minimum is raised by the body's length (`LS-Q5`: the process's own
  minimum before the arena is the stated margin, and
  `Arena::working_set_margin` reports it for each run);
- kept out of a core dump: `MADV_DONTDUMP` on Linux, `MADV_NOCORE` on
  FreeBSD. macOS has no per-page mark: there the step succeeds only when
  the process's hard core limit is zero, as `harden_process` sets it, so an
  arena started before that reports itself unprotected. Its read-back on
  macOS is owed (§13). On Windows the step reads the error mode and the
  `LocalDumps` policy (§7). A failure there carries a `DumpCause`
  (`NotHardened`, `Captures`, `KeyUnreadable`, `ValueUnreadable`,
  `ProgramUnnamed`). The refusal's message names the key and the fix.
  When a key cannot be opened, the global key or the program's subkey, it
  names that key and says to make it readable, and nothing else. The
  `DumpType` 1 fix is named only for a global `DumpType` that cannot be
  read, which the program's own overrides (Rick, 2026-12-29). The step also registers the body with Windows
  Error Reporting, which keeps it out of Windows' own reports only. The
  registration is undone at the drop, even when the policy failed the
  step. The policy is read once, at start;
- wiped in a forked child: `MADV_WIPEONFORK` on Linux, `INHERIT_ZERO` on
  FreeBSD, `VM_INHERIT_NONE` on macOS. Windows does not fork.

**Refusal (`LS-Q3`).** Under `OnRefusal::Refuse`, every service's choice, a
failed step ends `start` with a `Refusal`. It names the step, the system's
code, the lock limit when the step failed, and the bytes needed. Under
`OnRefusal::RunUnlocked`, the desk wallet's choice, every step is still
tried. `Arena::protection` reports `Unprotected` with the first refusal for
as long as the process runs, and the wallet's status read shows it. Only a
failed mapping ends `start` in both modes.

**A full arena (`LS-Q3`, Rick, 2026-12-29).** The arena does not grow
(§4). An admission past the plan is `Full`, and the arena meets none from
other memory. A service refuses the new unit. A desk wallet holds it in
ordinary memory and says so in its status read: `start` under
`OnRefusal::RunUnlocked`, and only under it, returns the `Unprotected`
capability with `Started`, whether or not the arena locked, and nothing
outside the crate can make one. The wallet admits a unit with
`Arena::reserve_or_unprotected(&NEED, &capability)`, which tries the arena
and reserves the unit in ordinary heap memory only when the arena refuses
it (Rick, 2027-01-01). It cannot be refused. With room free the slots come
from the arena and nothing is recorded. Past the arena, each handle drawn
adds itself to the crate's record when
it is drawn and takes itself off when it is wiped and dropped, so
`ordinary_memory_record()` lists, by unit and length, every secret held in
ordinary memory for as long as it lives, whether or not its reservation
still does (A3: a call on the crate, no wire field yet).

**Handles.** `HeapSecret<N>` owns one slot of `N` bytes (`LS-Q13`: the name
is the arena's; `shekyl-heap-secret`'s type of the same name is a plain
box until step 4 deletes that crate). It starts zero, has no `Deref` and
no `Clone`, and is `Zeroize` and `ZeroizeOnDrop`, wiping in place. `Locked<T>` owns one slot holding a `T` whose
bytes are all inline (§9 records each foreign type). It is built from a
value with no secret in it, and the owner then sets the secret through the
handle, as the receipt signer does with an `Option` that starts `None`. A
foreign key is built by value, so its constructor can leave a copy on the
stack, in its own frame, on its way into the slot (§9 shows the receipt
signer's path and that limit). A type aligned
to more than 16 bytes is refused at compile time. Dropping a handle drops
its value in place, wipes the slot and gives it back. Which slots are free
is a list in ordinary memory, allocated at start with room for every slot,
so no bookkeeping sits in a slot, live or free. `Debug` prints no byte.
Handles borrow the arena for `'static`. The process's arena is never
dropped, so no handle outlives its pages. A handle from an unprotected
reservation owns an allocation of ordinary memory of its slot's length,
aligned as a slot, and frees it after the wipe. A reservation and its
handles are `Send`: a unit reserved in one task may be built in another,
and a handle crosses an actor's mailbox. A forked child must exec or exit
without touching a handle: its body is zeros or unmapped there, and
all-zero bytes need not be a valid `T`. `scripts/ci/check_fork_sites.sh` holds
every first-party child call to `docs/ci/fork-sites.tsv`, which says why
each child touches no handle. The calls are the lists in that script: a
bare `fork`, `vfork`, `forkpty`, `posix_spawn`, `posix_spawnp`, `rfork` or
`pdfork`; `daemon` and `clone` only through `libc` or `nix`, or bare in a
file that imports that path; and every `pre_exec`. A new site fails the
gate until its row is written, and the sites found must reach the gate's
floor.

**Another backing (`LS-Q4`).** The `os` module is the seam. It maps
anonymous pages. Another kind of memory is added there, and a caller of
the arena does not change. `memfd_secret` stays out until the reopen
conditions in §6 hold.

**Where `unsafe` is (rule 145).** The root denies it. The items that call
the system (`os/unix.rs`, `os/windows.rs`) and the handles' reads and writes
through a slot's address (`slot.rs`) each allow it for themselves, with a
`// SAFETY:` comment per block.

**Miri (`LS-Q2`).** Miri cannot run `mmap` or `VirtualLock`. Under Miri
the body is a heap allocation of its own and every lock call succeeds
(`os/heap.rs`), so Miri checks the arena's pointer work: slot offsets,
alignment, wiping and each handle's borrows. A run off either end of the
body is out of that allocation, so Miri stops it where the guard pages
would fault. `.github/workflows/miri.yml` runs the crate's tests
under a dated nightly when the crate changes.

**Order at start.** A program calls `shekyl_process::start` before the
arena's `start`, since on Windows the dump step reads back the error mode
that hardening sets.

**The first read-back on Windows (2026-12-29, at `90e3155fa4`).** A probe
put a marker in a slot, then faulted. A `LocalDumps` full dump held the
slot's page and the marker, as it did with no exclusion registered.
Windows Error Reporting's own reports of the same crashes held no memory.
The probe did not call `shekyl_process::start`. It was not hardened, so
the fault reached Windows Error Reporting, which no shipped program's
fault does (`DC-Q21`). A panic in a shipped program ends through
`start`'s hook with `TerminateProcess`, not `__fastfail` (`DC-F46`); a
direct `abort` is still `__fastfail`.

**The second read-back on Windows (2026-12-29, at `a030e96a66`).** A
probe cleared the error mode it was handed (`DC-F44`), called
`shekyl_process::start` or not, put a marker in a slot and a copy in
ordinary memory, and ended one of six ways under a `LocalDumps` key for
the probe alone:

| Case | `DumpType` 2, no `start` (the control) | `DumpType` 2, `start` |
| --- | --- | --- |
| fault, stack overflow, panic, `abort`, failed allocation | a full dump, holding the slot and the copy | no dump |
| heap corruption the system detects | no dump | no dump |

The heap control wrote no dump by three routes: each ended with
`0xC0000374`, so the corruption was detected, and Windows Error Reporting
filed nothing. **Closed, no rerun (Rick, 2026-12-29).** The row is
recorded as showing nothing either way, and it decides nothing: a
full-dump policy fails the step whatever the crash. Under `DumpType` 2 the hardened arena reported
`Unprotected` with `Captures`, and its message named the program's
subkey and the fix.

Under `DumpType` 1, with no `start`, each of the five cases wrote a
minidump, and the slot's page was in none of them. That held with the
slot's address on the stack, and with the registration removed. The
ordinary copy was in most: a minidump takes ordinary heap memory a stack
word points at. With `start`, no case wrote a dump, and the arena reported
`Protected`.

**`DumpType` 1 passes on what was observed, not on a documented rule
(Rick, 2026-12-29).** The run was on Windows Server 2025 Datacenter, build
26100.33438. Nothing yet explains why a minidump takes heap a stack word
points at and not the slot's page. **Reopens** on a later Windows build,
or on any minidump found holding a slot's page. If it reopens, `DumpType`
1 fails the step too, and the fix the refusal names changes.

**Tests.** Each test reads the system's own account where there is one:

- **Linux:** `/proc/self/smaps` shows the body `lo`, `dd` and `wf`, and each
  guard `---p`.
- **Unix:** in a child process with `RLIMIT_MEMLOCK` at zero, `Refuse` is
  refused at the lock and `RunUnlocked` says why. The child fails if the
  lock was not refused, since root or `CAP_IPC_LOCK` would prove nothing.
- **macOS:** in a child process, the dump step fails under a hard core
  limit above zero and holds at zero.
- **Windows:** `VirtualQuery` shows each guard `PAGE_NOACCESS`,
  `QueryWorkingSetEx` shows each body page locked, and the margin is kept.
  In a child process with its error mode cleared, the dump step fails as
  not hardened; once the child hardens as `shekyl_process::start` does, the
  error mode no longer fails it.
- **Every platform, and under Miri:** `dump_policy::judge` against every
  case of §7's table, the program's subkey overriding the global values
  one by one; a refusal's message names the key and the fix.
- **Every platform, and under Miri:** a slot starts zero and is wiped when
  given back; an admission past the plan, or of a length it never counted,
  is `Full` with the counts; a reservation takes every length or none;
  twelve admissions at once for five units' room grant exactly five, each
  whole; a unit built against its need draws every slot, and a draw past
  it, or of a length it never counted, panics naming the unit and the type;
  a unit abandoned part-drawn gives every slot back, zero; a desk wallet's
  admission with room free takes arena slots and records nothing, and past
  the arena takes ordinary memory whose handles are recorded while they
  live, past the reservation's drop; slots are aligned and do not overlap; a
  held value is dropped once; reservations and handles cross threads.
- **Every platform but Miri:** the production `start` under `RunUnlocked`
  gives the `Unprotected` capability, and under `Refuse`, in a child
  process hardened as a service is, gives none.

Each reservation test was shown to fail with what it checks removed: on a
build VM at `e530a0ea75`, fourteen edits each failed a test on its assertion
(all or nothing; the free check; the give-back of undrawn slots; the
record's give-back; the unprotected count; the over-draw; the capability
under each mode; a plan's unit count; a need's stride sum; each handle's
wipe; the desk wallet's call going straight to ordinary memory, and never
falling back).

Each test was shown to fail with what it checks removed: on a build VM at
`4d25d8d519`, eight edits each failed a test, and two edits each stopped
Miri with undefined behaviour. A wipe 48 bytes past the body's last slot
passed Miri while the guards were part of the body's allocation
(`dd17e7872e`) and stopped it once the body was its own (`21d052df1f`).
