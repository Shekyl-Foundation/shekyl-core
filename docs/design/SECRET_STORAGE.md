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
**Round 1 (§16, `LS-Q10`…`LS-Q15`) was posed on 2027-01-01, at Rick's
brief of that day, and ruled by him the same day**, each with the
conditions recorded in its section (§16.4–§16.9). It reopened the shape
in which the secret types move onto the arena: the arena is mandatory,
a secret's slot is reserved at admission, `HeapSecret<N>` is the arena's
handle, and work on secrets runs on a stack the crate owns. Two of the
HeapSecret PR's questions were ruled there (A3, A4), and three were
replaced by the round (A1, A2, A5). Crypto Audit builds the order from
step 2a (§16.9); the staking service lane reviews those PRs, and Crypto
Audit reviews the staking service lane's.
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

**Amended 2027-01-01 (Round 1):** the contract changes and
`shekyl-heap-secret` is deleted; `HeapSecret<N>` is the arena's handle,
exported from `shekyl-locked-pages` (`LS-Q11`, `LS-Q13`, §16.5, §16.7).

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

**Amended 2027-01-01 (Round 1):** the outcome stands, and the route
changes. A service's refusal is at admission, when its unit's slots are
reserved; a desk wallet reaches ordinary memory only through the
`Unprotected` capability, which exists only in a process started
`RunUnlocked`, and its record is held by each secret drawn that way
(`LS-Q11`, §16.5).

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

**Amended 2027-01-01 (Round 1):** work on those secrets runs on a stack
the crate owns, locked, dump-excluded and wiped after each job (`LS-Q14`,
§16.8).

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

The crate `LS-Q1` ruled, built to `LS-Q2`'s four conditions.
`shekyl-crypto-pq`, `shekyl-onion-key` and `shekyl-persona-keystore`
link it. The staking service's persona keys are drawn from it, but no
binary calls that path yet (§16.9), so no binary's status read claims
it. **Replaced 2027-01-01** by Round 1's order (`LS-Q15`, §16.9).

**One arena per process, sized at start.** `start(&Plan, OnRefusal)` makes
the process's arena once; a second call is `AlreadyStarted`. A `Plan`
counts every slot the process will hold. The only counter is
`Plan::need(&NEED, units)`: a length is rounded inside the unit's `Need`
(up to 16 bytes, and only when that multiple fits a layout), and the plan
adds that need once for a fixed unit and at its cap for a counted one
(`LS-Q2`, `LS-Q12`). A length that does not fit a slot is refused when the
need is built, so it never becomes a count. After `start` the arena maps,
locks and grows nothing. `start` returns `Started`, the
only way to the arena: there is no call that finds the arena without it.
`Plan::locked_len` gives what a plan locks on this system, so the daemon's
inbound bound (§4) can be computed before the arena exists.

**Reservations (`LS-Q11`, `LS-Q12`).** A crate declares one unit's need as
a constant beside the unit's type: `Need::new("unit").bytes::<N>(count)`
for `HeapSecret<N>` slots and `.values::<T>(count)` for `Locked<T>` slots,
each entry keeping its type's name. Where a count enters the process, the
admitting code calls `Arena::reserve(&NEED)`. It takes every slot the unit
needs from the free lists, or none. The free lists are one lock: the
lengths are checked and taken under it, so two admissions at once are each
whole or refused, and a take that came back short is a defect rather than
an admission that succeeded. A refusal is `Full`, naming the unit, the
length short, the slots it needs, the slots free and the slots the plan
counted (0 for a length it never counted), for the operator's message
(rule 82). Handles are then drawn
from the reservation (`HeapSecret::zeroed_in`, `HeapSecret::copied_from_in`,
`Locked::new_in`) and a draw cannot fail. A draw past the reservation, of a
length it holds none of left, is a defect in the unit's `Need`: it panics
with the unit and the type, which ends the process under `panic = "abort"`.
A reservation dropped gives back what it did not draw, so a unit that
never completes leaves no slot taken once its handles drop.
`Reservation::undrawn` is the unit gate's read: a unit built against
exactly its need leaves 0. It saturates at `usize::MAX`, as the need's own
count does, since an ordinary-memory reservation holds counts, not slots.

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
  is `Full` with the counts; a length that does not fit a layout is not a
  stride, so it never enters a plan; a reservation takes every length or
  none;
  twelve admissions at once for five units' room grant exactly five, each
  whole; a unit built against its need draws every slot, and a draw past
  it, or of a length it never counted, panics naming the unit and the type;
  a unit abandoned part-drawn gives every slot back, zero; a desk wallet's
  admission with room free takes arena slots and records nothing, and past
  the arena takes ordinary memory whose handles are recorded while they
  live, past the reservation's drop; an ordinary-memory reservation whose
  counts sum past `usize` reads back saturated; slots are aligned and do
  not overlap; a held value is dropped once; reservations and handles
  cross threads.
- **Every platform but Miri:** the production `start` under `RunUnlocked`
  gives the `Unprotected` capability, and under `Refuse`, in a child
  process hardened as a service is, gives none. On Windows the host's own
  `LocalDumps` policy may refuse that start at the dump step; a refused
  start gives no capability either, and the test allows it, naming each
  cause a host's policy gives, so a new cause must be placed there.

Each reservation test was shown to fail with what it checks removed: on a
development machine at `a2d7b01e28`, twenty-one edits each failed a test.
They removed: all or nothing; the free check, against a full arena and
against admissions at once; the give-back of undrawn slots, at the
reservation's drop and on the free lists; the give-back of a dropped
handle's slot; the record's count at a draw and its give-back; a plan's
unit count; a need's stride sum; a stride's rounding, its zero check and
its `isize::MAX` check; an ordinary draw's count; the arena's over-draw;
the capability under each mode; each handle's wipe; the desk wallet's call
going straight to ordinary memory, and never falling back. Each failed on
the test's assertion, with two exceptions. Without the free check, the
take's own check ends the admission first (a short take is a defect); with
that also removed, both tests fail on their assertions. Without the
draw's count, the test fails on its assertion, and the record, which fails
closed, then ends the process in the handle's drop.

Each test was shown to fail with what it checks removed: on a build VM at
`4d25d8d519`, eight edits each failed a test, and two edits each stopped
Miri with undefined behaviour. A wipe 48 bytes past the body's last slot
passed Miri while the guards were part of the body's allocation
(`dd17e7872e`) and stopped it once the body was its own (`21d052df1f`).

## 16. Round 1: the arena as a first-class part (`LS-Q10`…`LS-Q15`, rule 126)

**Status: RULED 2027-01-01.** Posed the same day at Rick's brief of
2027-01-01, and all six questions ruled by Rick that day: `LS-Q10` to
`LS-Q13` as picked, with the conditions each section records; `LS-Q14`
as picked, with four conditions; `LS-Q15` with its step 2 split in two.
The measurements (§16.3) and the candidates stay as posed; each
section's ruling follows its pick and, where the two differ, the ruling
holds.

**Read at:** dev `aafa6ecc19`, later than the brief's `c9f6a708db`. In
this section every `path:N` is at that commit, relative to `rust/` unless
it names `docs/`, `scripts/` or a crate outside the workspace. Where the
brief and the code disagree, the code wins, and §16.2 lists each place.

### 16.1 Rick's direction, and what it reopens

"We are essentially building this greenfield, so we can build this right.
If we need to be more elaborate or more integrated, or we need it to do
something in particular to make it its own first-class crate, we can do
all those things." (Rick, 2027-01-01.)

The HeapSecret PR (#2187) had put five questions (A1–A5) to Rick. Their
dispositions after this brief:

- **A3, ruled:** the record of secrets held in ordinary memory is a call
  on the crate, with no wire field yet.
- **A4, ruled (Rick, 2027-01-01):** no Android wallet is built, so the
  arena links unconditionally. `os/unix.rs`'s `compile_error!` for any
  other Unix system stays, and there is no `cfg` gate. The mobile wallet
  is the `shekyl-mobile-wallet` repository, and it is not built.
- **A1, A2 and A5, not confirmed.** Each kept something of the old shape
  so as not to change callers:
  - A1 kept `HeapSecret::zeroed` infallible, so a secret could land in
    ordinary memory in a service, with an alarm afterwards.
  - A2 kept a state in which a shipped binary has no arena and
    `HeapSecret` is a plain box.
  - A5 kept the copy that the FN-DSA decode leaves on a dead stack frame.

  `LS-Q10` to `LS-Q14` pose the shape with those constraints removed.

**Rulings a pick below would change.** Each pick says which one.

- `LS-Q1`: `HeapSecret`'s contract stays unchanged (§3). Changed by
  `LS-Q13`.
- `LS-Q3`: a desk wallet with a full arena holds that one secret in
  ordinary memory (§5). The outcome for the person stays; `LS-Q11` changes
  how it is reached.
- `LS-Q6`: the one-computation secrets stay outside the arena, and a desk
  wallet's can reach swap for the length of one operation (§9). Changed by
  `LS-Q14`.
- §15: nothing links the arena yet, and `HeapSecret` moves onto it next.
  Replaced by `LS-Q15`'s order.

All four were changed as picked, by the 2027-01-01 rulings.

### 16.2 Where the brief and the tree differ

- **The construction sites: 24, not 17.** Counting rule: every call of
  `HeapSecret::zeroed` or `HeapSecret::copied_from` outside
  `shekyl-heap-secret`. A call is test-only when a `cfg` keeps it out of a
  build with `test` off. Each call was read in place.
  - 20 are in `shekyl-crypto-pq`. One more, `tx_key.rs:374`, is under
    `cfg(any(test, feature = "test-utils"))`, and one is in
    `archival_p_seal_tests.rs`; neither counts.
  - 4 are in `shekyl-onion-key`.
  - Two of the 24 construct more than once per call:
    - the macro arm at `archival_p_halves.rs:97` expands once for each
      non-`key` row of the persona seed sets: 3 serving and 7 custody, so
      10 secrets per persona derivation;
    - `take_heap` (`archival_p_halves.rs:229`) makes the same 10 when a
      seed set is read back.

  Of the 24, 4 make a secret that lives only for one computation:
  - `shekyl-onion-key/src/lib.rs:167`, the seed of an ephemeral onion key;
  - `shekyl-crypto-pq/src/tx_key_store.rs:172`, `:224` and `:245`, the lookup tag's input and
    the seal and open buffers.

  The other 20 make a secret something keeps or carries past one
  computation. Two of them look like one-computation secrets and are not:
  - `tx_key.rs:285`, a `StoredTxKey` on its way to the seal, crosses the
    KeyActor's mailbox (`StoreTxKey`,
    `shekyl-engine-core/src/engine/key_actor/tx_keys.rs:451`) and lives
    until its record is sealed, on another task;
  - `archival_p_halves.rs:910`, the release seed, is kept as
    `PersonaCustodyKeys`'s `release_tx` (`:931`).
  `shekyl-crypto-pq/src/account.rs:225` is among them: it is the one place a `SaltForKey` is
  derived, and the key is kept.
- **`HeapSecret` is not most of the inventory.** Of the 60 `long` rows in
  `docs/ci/inline-secret-fields.tsv`, 7 are typed `HeapSecret`, and 2 more
  are the two seed sets, whose 10 fields are `HeapSecret`. The other 51
  are:
  - `Zeroizing` arrays of several lengths (17), and plain arrays (5);
  - `Vec<u8>` or `Zeroizing<Vec<u8>>` (8);
  - scalar and field types (11), among them `<Ed25519 as Ciphersuite>::F`
    (4) and `C::F` (2);
  - foreign key types (`StaticSecret`, `ml_kem_768::DecapsKey`,
    `Box<Option<SigningKey1024>>`, `ThresholdKeys`) and other types (10).

  `LS-Q13`'s "one type" reaches all 60, not only the 24 sites.
- **`shekyl_process::start` is every binary's first statement, as the
  brief says.** The brief cites only `shekyl-process/src/lib.rs:47`, so
  here are the calls:
  - `shekyl-cli/src/main.rs:116`, `shekyl-wallet-rpc/src/main.rs:61` and
    `shekyl-rpc-tunnel/src/main.rs:21`;
  - `shekyld`, through `shekyl_daemon::main` (`shekyl-daemon/src/lib.rs:50`);
  - the GUI wallet's first statement, line 125 of its back end's
    library root, in its own repository.

  `scripts/ci/check_binaries_start_first.py` holds every release-matrix
  binary to it.

  Two facts bear on `LS-Q10`:
  - The call runs before an argument is read, and some of a plan's inputs
    are read later: `rpc-connections-max`, a configured count with no
    maximum (`shekyl-daemon-config/src/table.rs:397`,
    `sections/mod.rs:176`), and, for a custody half, the slot count it
    keeps as its own record (§4).
  - The daemon's configuration load, which reads that count, also builds
    a long-lived secret, the SOCKS credential
    (`shekyl-daemon-config/src/sections/posture.rs:286`).
- **The KeyActor exists, as the brief says:** `KeyActor`
  (`shekyl-engine-core/src/engine/key_actor.rs:114`) holds the wallet's
  `LocalKeys` (`:116`).
- **§9's limit, that a key "can leave a copy on the stack on its way into
  its slot" (#2187): the receipt signer's does.** Its decode left a copy
  on every platform probed (§16.3).

### 16.3 Measurements (2027-01-01)

A throwaway probe, never committed and not arena code, was built on dev
`aafa6ecc19` with the workspace's release profile and its pins. It calls
the production functions of `shekyl-crypto-pq` and the pinned `fn-dsa`
and `fips203`. Each job runs on a new thread whose stack the probe filled
with a pattern first; the probe then reads the stack back:

- **The depth:** the stack the job used, measured from the stack's top to
  the lowest byte that no longer holds the pattern.
- **What the job left behind.** Known 64-byte pieces of five keys,
  counted on the dead stack:
  - for FN-DSA, the last 64 bytes of the verifying key. The decoded
    `SigningKey1024` carries it at a fixed offset after its secret `f`,
    `g`, `F` and `G` (fn-dsa-sign 0.4.0, its library root, lines 155–160). So where it
    occurs, the probe also reports how many of the 2,048 bytes at `f` and
    `g`'s offset are small (|x| ≤ 16), as FN-DSA-1024's `f` and `g` are
    and the fill pattern is not;
  - 64 bytes of the encoded FN-DSA signing key;
  - ML-DSA's secret `K`;
  - 64 bytes of ML-KEM's decapsulation key.

  The check finds whole copies of these pieces; a copy partly overwritten
  is not counted. No other secret is searched for: an Ed25519 key, a
  scalar, a seed, a decoded ML-DSA key past `K`, or `F` and `G` on their
  own. "None found" below means none of these five, not a clean stack.
- **The same job followed by a scrub frame:** a zeroed local array on the
  same thread after the job returns, of the smallest size class (64, 128,
  256 or 512 KiB) at or above the job's depth plus 4 KiB. The probe then
  counts what is left. On Windows the scrub run is a second new thread
  that runs the same job and then the scrub.

The hosts: a build VM (Linux x86_64), the floor device (Raspberry Pi 4,
Linux aarch64, 4 KiB pages), a FreeBSD 15.1 host, a macOS host on Apple
silicon (16 KiB pages) and a Windows Server 2025 host. On the three Unix
systems the job's thread runs on a stack the probe mapped (on Linux read
back from `smaps` as `lo`, `dd` and `wf`). On Windows, which cannot run a
thread on a stack the caller mapped (below), each run is a new thread
whose 1 MiB stack was committed at creation; the thread makes its lowest
page a guard page, locks the rest, and fills everything below its own
frame less 1 KiB. So a Windows depth is measured from 1 KiB under the
probe's frame, not from the stack's top, and its empty job reads 0. Each
host ran the probe twice; the figures below are the second run. On Unix
its depths match the first run's within 0.4 KiB. Windows' first run used
one thread for every job and no scrub run, so it is not comparable and is
not used.

**Stack depth, and what each job leaves** (bytes; "left" is the count of
whole copies found after the job; after a scrub frame the count was 0 for
every job on every platform):

| job | Linux x86_64 | Pi 4 | FreeBSD | macOS | Windows | left |
| --- | --- | --- | --- | --- | --- | --- |
| thread start, and on Linux the thread's TLS, which glibc puts in a given stack (an empty job) | 6,392 | 8,080 | 3,616 | 272 | 0 | — |
| `FnDsaHybridSigner::new` (the receipt signer's decode, §9) | 361,464 | 363,136 | 357,000 | 357,144 | 356,232 | 1 decoded key: 1,985 of 2,048 bytes at `f` and `g` small, on every platform |
| `derive_persona_handoff` | 308,528 | 313,744 | 304,064 | 307,528 | 303,384 | 1 decoded key (1,975 of 2,048 small) among 8–9 public-key copies¹ |
| `PersonaCustodyKeys::from_seeds` | 296,032 | 301,232 | 291,568 | 295,016 | 290,888 | 2 public-key copies¹ |
| FN-DSA sign, key decoded at each sign | 251,000 | 252,656 | 246,536 | 246,680 | 245,832 | none found |
| ML-DSA-65 sign (hybrid) | 214,416 | 223,584 | 209,952 | 213,560 | 209,224 | 1 copy of `K` |
| `PersonaServingKeys::from_seeds` | 70,115 | 70,976 | 65,651 | 65,032 | 65,451 | 4–6 public-key copies¹ |
| FN-DSA key generation | 66,131 | 66,976 | 61,667 | 61,032 | 61,435 | 2–3 copies of the new verifying key, not checked for `f` and `g`; the key generation's own `f`, `g`, `F` and `G` were not searched |
| ML-KEM-768 key generation, then encapsulation | 39,648 | 41,632 | 36,384 | 36,392 | 35,544 | none found |
| ML-KEM-768 key generation | 38,496 | 34,144 | 28,944 | 28,920 | 34,104 | none found |
| ML-KEM-768 decapsulation | 32,528 | 34,624 | 28,064 | 28,520 | 27,528 | none found |
| FN-DSA sign with the held key | 16,760 | 18,624 | 12,296 | 12,520 | 13,384 | none found |

¹ Copies of the verifying key whose `f` and `g` offset holds 200–800 small
bytes of 2,048: arrays of the public key, not a decoded key.

The encoded signing key, searched for in the four decode variants below, was found in none.

**Whether the decode's copy stays depends on code generation, not on our
source.** Four ways of taking the crate's decode into a heap slot, on a
key of the probe's own (copies of the decoded key found afterwards; 1,992
of 2,048 bytes at `f` and `g` small in each):

| how the decode reaches its slot | Linux (both), FreeBSD, macOS | Windows |
| --- | --- | --- |
| into a local, used, then wiped (as `fn_dsa_sign` does, `shekyl-crypto-pq/src/fn_dsa_hybrid.rs:545`) | 1 | 1 |
| into a local, swapped into an empty heap slot, the local wiped (as `fn_dsa_decode_held` does, `fn_dsa_hybrid/signer.rs:230`) | 0 | 1 |
| assigned into an empty heap slot | 0 | 1 |
| `Box::new` of the decode | 0 | 1 |

The copy found after "into a local, then wiped" is not the local, which
was wiped: it is in the decode's own frame. The receipt signer's real
path (`FnDsaHybridSigner::new`) left one on every platform. The same
source pattern left none in the probe's copy of it on Unix, and
`fn_dsa_sign`'s left none in the "decoded at each sign" job, whose sign
overwrote the region afterwards. No arrangement of our source was seen to
leave no copy on every platform. A scrub frame removed every copy, in
every variant, on every platform.

**Running a thread on a stack the crate owns, by platform.** What was
probed and what was only read is said for each.

- **Linux (probed).** `pthread_attr_setstack` on a mapping the crate made.
  The thread ran there, and the body read back `lo`, `dd` and `wf` with
  `Locked: 4096 kB`, on both x86_64 and the floor device. glibc puts the
  thread's descriptor and its thread-local storage at the top of a stack
  it is given, so that thread's thread-locals are locked as well.
- **FreeBSD (the thread probed; the lock refused).**
  `pthread_attr_setstack` ran the thread. `mlock` was refused (`ENOMEM`)
  at the account's own 64 KiB limit, as in §2.2, so a locked owned stack
  was not shown on FreeBSD; a service under the `daemon` class has
  128 MiB, and was not probed. The `libc` crate (0.2.191) has no
  `pthread_attr_setstack` for FreeBSD or macOS, so the probe declared it
  itself. The arena crate would do the same, or add the binding to `libc`
  first.
- **macOS (probed).** `pthread_attr_setstack` ran the thread, with 16 KiB
  pages, and `mlock` succeeded. As §15 says, there is no per-page dump
  mark.
- **Windows (the committed stack probed; the alternative read).** No
  documented call runs a thread on memory the caller mapped:
  `CreateThread` takes a size, and a fiber's stack is the system's. That
  was read in the API's documentation, not probed. The route probed lets
  the crate own the thread and lock the thread's own stack:
  - `CreateThread` without `STACK_SIZE_PARAM_IS_A_RESERVATION` commits
    the whole stack at creation, read back with `VirtualQuery` as one
    committed read-write region of 1 MiB with no guard page in it;
  - `GetCurrentThreadStackLimits` finds that region;
  - `VirtualProtect` to `PAGE_NOACCESS` made its lowest page a guard
    page, and succeeded;
  - `VirtualLock` locked the rest (1,020 KiB) once the working set was
    raised by that much.

  Each job ran on such a thread, a new one per run.
- **A system-allocated stack, found and locked from inside its thread.**
  This is the route for a thread the crate does not start. A 2 MiB `std`
  thread stack locked on Linux (with `MADV_DONTDUMP`) and on macOS. On
  FreeBSD the lock was refused at the login limit.

**The receipt sign at the floor** (Raspberry Pi 4, the workspace's
release profile with `overflow-checks = true`, 200 signs each, in two
rounds three minutes apart; the stack is the decode's depth plus 64 KiB,
420 KiB). "Added" is against the first line, from the first round's
medians. An earlier run, of the probe before its fourth row was added,
agreed with these within 0.09 ms on every median it shares:

| how the held receipt sign runs | median, first round | median, second round | p90, first round | added |
| --- | --- | --- | --- | --- |
| on the caller's thread (today's sign, without today's hops) | 1.655 ms | 1.655 ms | 1.686 ms | — |
| on the caller's thread, then a scrub frame of the 64 KiB class | 1.675 ms | 1.672 ms | 1.700 ms | +0.020 ms |
| a standing thread on the locked stack: a channel hop, the sign, a scrub frame of the 64 KiB class, the hop back | 1.723 ms | 1.723 ms | 1.745 ms | +0.068 ms (4 %) |
| **a standing thread on the locked stack, wiping the whole stack below its own frame after each sign** instead of a scrub frame | 1.839 ms | 1.838 ms | 1.856 ms | +0.184 ms (11 %) |
| a new thread per sign on a stack mapped at start, the stack's top 23 KiB wiped after | 2.762 ms | 2.851 ms | 3.080 ms | +1.107 ms (67 %) |
| the same, the whole 420 KiB stack wiped after | 3.010 ms | 2.949 ms | 3.502 ms | +1.355 ms (82 %) |
| a new mapping, lock, thread and unmap per sign | 4.306 ms | 4.295 ms | 4.506 ms | +2.651 ms |

Wiping the whole 420 KiB stack alone takes 0.063–0.069 ms there. The
decode (`FnDsaHybridSigner::new`) takes 0.574–0.575 ms on the caller's
thread and 1.223–1.226 ms on a new thread per job. The held sign's
1.655 ms is above §9's 1.42 ms. The two were measured with different
builds (§9's without `overflow-checks`) and different harnesses; the
difference was not broken down.

The probe, its logs and the commands are kept with the Foundation's host
records, not in this repository.

### 16.4 `LS-Q10`: is the arena mandatory?

**Problem.** Today three things are true:
- a process can run with no arena: `arena()` is `None` until `start`
  (`shekyl-locked-pages/src/lib.rs:516`);
- `HeapSecret` is a plain box;
- nothing orders a secret's construction after the arena's start.

So "no arena in this process" is a state every caller and every status
read must handle, and a secret built early lands in ordinary memory
without anyone choosing that.

**Findings** (§16.2):
- The plan's inputs come after the first statement: a configured count
  with no maximum, the lock limit (readable at once), and a custody half's
  own record (a file).
- The daemon's configuration load builds the SOCKS credential in the same
  pass that reads the count.
- `shekyl-locked-pages` dev-depends on `shekyl-process`, on Windows only
  (`shekyl-locked-pages/Cargo.toml:44`), so that a test child hardens
  itself. If `shekyl-process` depended on the arena, the arena's Windows
  tests would build two copies of the crate, each with its own
  process-wide arena.

**Candidates.**

- **(a) `start(PROGRAM, plan)` with a constant plan at the first
  statement.** Every count is planned at its maximum. This needs a maximum
  for `rpc-connections-max` (today any `u32`). A custody half's record
  cannot be known before a file is read, so (a) cannot plan a custody
  half.
- **(b) One call, two steps:**
  `shekyl_process::start(PROGRAM, |hardened| -> Plan)`:
  1. It hardens the process.
  2. It runs the binary's plan step, which may read only counts: the
     configured counts, the lock limit, a custody half's record.
  3. It starts the arena from the returned plan.
  4. It returns a `Started` value.

  Nothing can build a secret before it returns: after `LS-Q11`, building
  a secret needs a reservation, and only `Started` gives one. A
  configuration file that holds a secret is read twice: once for its
  counts inside the plan step, and once in full afterwards. What the
  second read parses goes straight into the arena; the file's text is in
  ordinary memory for the length of the parse, and is wiped after.
- **(c) Keep a separate `shekyl_locked_pages::start`** called second, and
  gate its position. The order is then a convention held by a gate
  rather than by the type.

**Pick: (b).** Its costs:
- every binary's first statement changes: the four release binaries, the
  GUI wallet, and the staking halves when they exist;
- `check_binaries_start_first.py` checks the new form;
- `shekyl-process` takes `shekyl-locked-pages` as a dependency. Its
  Windows test child then calls the hardening function directly instead
  of through `shekyl-process`, so that no dependency cycle gives it two
  arenas;
- the daemon's configuration reader gains a counts-only pass;
- "no arena in this process" stops being a state: `arena()` and its
  `Option` go.

**Tests and tools.** They are the larger count. Crates whose normal
dependencies reach `shekyl-heap-secret` (by `cargo metadata`):
- 68 of the workspace's 149 crates. Their targets:
  - 65 libraries' unit tests;
  - 211 integration tests;
  - 43 benches;
  - 5 examples;
  - 26 binaries: the 4 release binaries and 22 tools, spikes and
    simulators.
- 8 more crates reach it through dev-dependencies only.
- Of the 12 fuzz crates, 9 reach it, with 36 fuzz targets.
- The GUI wallet's back end reaches it: 1 integration test file, and unit
  tests in 46 source files.

A test has no `main`. Two ways, and they conflict with each other:

- **(i) The production call, with a test's plan.** A fixture calls
  `shekyl_process::start` once per test process (the arena is per
  process). It passes `OnRefusal::RunUnlocked`, since a test host's lock
  limit is not the test's subject, and a plan that is the sum of the
  units the test binary builds, at the test harness's thread count.
  There is no second code path, only test inputs to the production one.
  What it costs:
  - every test process hardens itself: no core dump and no tracer, the
    latter with `PR_SET_DUMPABLE` 0 on Linux, which a debugger in
    development would meet;
  - each test binary's plan has to be written.
- **(ii) A lazily started test arena,** started by the first secret built
  in a test build. That is a second path that production never takes: the
  seam Rick ruled out on 2026-12-31 ("tests go through production
  pathways"). It is listed only to say why it is not picked.

**Pick: (i).** Tools, simulators and spikes call the same `start` with a
plan of their own. So does a fuzz target, in its harness's
initialisation, since libFuzzer owns `main`. Miri runs the heap backing
(`os/heap.rs`, §15) as today.

**RULED (Rick, 2027-01-01): (b).** `shekyl_process::start(PROGRAM, plan
step)` hardens the process, runs a counts-only plan step, starts the
arena, and returns a token. No secret can be made without the token.
- Tests call the production start. There is no test-only path.
- One shared test plan, built from the units' `Need`s at a generous
  count, started `RunUnlocked`. This replaces (i)'s plan per test binary.
- Test processes are not dumpable. A debugger launches a test; it does
  not attach to one.

### 16.5 `LS-Q11`: where the fallible step lives

**Problem.** With `HeapSecret::zeroed` infallible (A1 as proposed), a
service that meets a full arena either aborts or falls back to ordinary
memory and raises an alarm after the fact. Neither is a refusal the
operator can act on at the point where the count came in (`LS-Q3`).

**Candidate (the brief's): a reservation.** Where a count enters, the
admitting code reserves every slot that one unit will need, and that step
can be refused:
- the wallet opened;
- a persona's handoff accepted;
- a connection admitted, P2P or RPC;
- a channel opened;
- a pending transaction started.

`Arena::reserve(&Need) -> Result<Reservation, Full>`. Constructions after
that draw from the reservation and cannot fail. A reservation dropped
gives back its unused slots. A service then has no path to ordinary
memory, by type, and needs no alarm after the fact: the refusal is at
admission, with the message `LS-Q3` already ruled.

**What each of the 24 sites becomes.** Their cost is most of this
question's cost.

- **The 20 that make a kept or handed-off secret** take the reservation
  of the unit that keeps it (for a `StoredTxKey`, the send that makes
  it): `zeroed_in(&mut Reservation)` and
  `copied_from_in(&mut Reservation, …)`. The macro (10 per persona)
  draws from the persona's reservation.
- **The 4 that make a one-computation secret** run on `LS-Q14`'s stack
  if it is ruled, and draw nothing from the arena. Otherwise they draw
  from the reservation of the unit whose work they are.
- **Four sites have nowhere to carry a reservation:**
  - `Clone` for `SaltForKey` (`shekyl-crypto-pq/src/account.rs:269`) and `duplicate` in
    `shekyl-onion-key` (`:266`). `Clone` cannot take a parameter, so both
    become `duplicate_in(&mut Reservation)` and `Clone` goes.
  - The two `serde` visitors for `StoredTxKey` (`tx_key.rs:427`, `:443`).
    `Deserialize` has no context to carry one. A search found no
    production deserialiser of a `StoredTxKey` since the keys moved to
    the KeyActor's own file (§4). If the build confirms none, the impls
    are deleted; otherwise they become a `DeserializeSeed` that takes the
    reservation.

**The desk wallet's explicit unprotected path, and its record.**
- `start` under `OnRefusal::RunUnlocked`, the desk wallet's choice (§15),
  returns with `Started` an `Unprotected` capability. `start` under
  `Refuse` does not.
- Only a holder of that capability can call
  `Reservation::unprotected(&Need, &Unprotected)`. It returns a
  reservation backed by ordinary heap memory and adds the need's types
  and counts to the crate's record (A3: a call on the crate).
- The record is held by each handle drawn from that reservation, not by
  the reservation: a reservation can be dropped while what it drew
  lives. A handle takes its share of the record when it is drawn and
  gives it back when it is wiped and dropped, so the status read shows
  the record for as long as any secret in ordinary memory lives
  (`LS-Q3`).
- A service never holds the capability, so it has no call that yields
  ordinary memory.

**A draw past the reservation** is a defect in a unit's declared need
(`LS-Q12`), not a runtime condition. It ends the process with a message
that names the type and the unit, as an allocation failure does. The gate
in `LS-Q12` is what keeps it from happening.

**Pick: the reservation, as above.** It reverses `LS-Q1`'s "contract
unchanged" (`LS-Q13`). Cost: every admission point gains a refusal path
and its message (rule 82); 24 sites change their signatures; 4 sites
change form.

**RULED (Rick, 2027-01-01).**
- Slots are reserved at admission.
- The `Unprotected` capability exists only in a process started
  `RunUnlocked`.
- `Clone` is removed from the two secret types that have it.

*Lane's note on the code, not part of the ruling:* of the types that
hold a `HeapSecret`, only `SaltForKey` implements `Clone`
(`shekyl-crypto-pq/src/account.rs:267`); the other is the onion
keypair's `duplicate` (`shekyl-onion-key/src/lib.rs:264`), a clone by
another name. They are the two sites above, each becoming
`duplicate_in(&mut Reservation)`.
- A reservation is given back when its unit never completes. This has a
  test.

**Amended (Rick, 2027-01-01, on #2195).** The public
`Reservation::unprotected(&Need, &Unprotected)` above is replaced by one
call on the arena, `Arena::reserve_or_unprotected(&Need, &Unprotected)`.
It tries the arena and reserves in ordinary memory only when the arena
refuses the unit as `Full`, so with room free the slots come from the
arena and the record stays empty. The ordinary-memory reservation is
private to the crate, and this call is its only caller (§15).

### 16.6 `LS-Q12`: who counts

**Problem.** A plan counted by hand (§4's tables) drifts from the code
the moment a unit gains a secret, and the first sign is a full arena in
the field.

**Candidate (the brief's): each crate declares the need of one of its
units**, as a `Need` constant next to the unit's type:
- one persona's custody keys and one persona's serving keys
  (`shekyl-crypto-pq`);
- one Noise session (`shekyl-noise`) and one channel session
  (`shekyl-rpc-channel`);
- one open wallet and one pending transaction (the engine);
- the daemon's fixed secrets (`shekyl-daemon`);
- the onion key (`shekyl-onion-key`).

§4's tables have 9 such units. A binary's plan is its fixed units plus
each counted unit times its cap. It is not a hand count.

**The gate.**
- For each unit, a test builds one through the unit's production
  constructor, against a reservation of exactly its declared need, and
  succeeds only if nothing drew past it and every slot was drawn. This is
  the production pathway, with the count as the subject.
- The inventory gate (`LS-Q8`) then checks that every `long` row's type
  is in some unit's need, and that every need's type is a row.

**Pick: as the brief proposes, with that gate.** Cost: 9 `Need` constants
and 9 tests; and the plan step of each binary (`LS-Q10`) is written as
sums of them.

**RULED (Rick, 2027-01-01).**
- Each crate declares one unit's `Need`.
- A per-unit test draws every slot the `Need` states and shows none is
  drawn past it.
- The inventory gate carries the declarations.

*Lane's note, not part of the ruling:* the ruling is read as the need of
each unit declared in the crate that owns the unit's type, so
`shekyl-crypto-pq` declares two (the custody and serving keys), as
listed above.

### 16.7 `LS-Q13`: one type

**Problem.** Two types for "a secret on the heap" (`HeapSecret`, a box;
the arena's `LockedBytes`) let a caller pick the unprotected one.

**Candidate (the brief's): `HeapSecret<N>` is the arena's handle.**
- `shekyl-heap-secret` as a separate box goes. Its name stays, as the
  arena crate's export or as a one-line crate that re-exports it. The pick
  is to delete the crate and export the name from `shekyl-locked-pages`:
  one crate, one owner.
- The 24 sites change as `LS-Q11` says.
- The other 51 `long` rows (§16.2) move onto `LockedBytes<N>` or
  `Locked<T>`, surface by surface, in `LS-Q15`'s order.

**What the GUI wallet changes.** Nothing names `HeapSecret` in its tree.
It changes its first statement (`LS-Q10`),
its lock file, and its status words for the unprotected record
(`LS-Q11`). Its own Tauri-side holders stay as §11 says.

**Pick: as the brief proposes, the crate deleted.** It reverses `LS-Q1`'s
"contract unchanged".

**RULED (Rick, 2027-01-01).**
- `HeapSecret<N>` is the arena's handle.
- The `shekyl-heap-secret` crate is deleted. The name is exported from
  `shekyl-locked-pages`.
- The other 51 long-lived rows move in step 5 (`LS-Q15`).

### 16.8 `LS-Q14`: a stack the crate owns, for work on secrets

**Problem.** `LS-Q6` left the one-computation secrets on ordinary thread
stacks (§9). §16.3 measures what that leaves:
- one whole decoded FN-DSA key on the dead stack after every receipt
  signer is built, on every platform;
- one ML-DSA secret `K` after every ML-DSA sign;
- a decoded key after a persona derivation.

Those are the copies of the five keys the probe searched for; other
secrets on the same stacks were not searched (§16.3). Whether a copy stays was not in our source's control. On an ordinary
stack it is outside the arena: it can reach swap in a desk wallet, and
a dump's exclusion covers it only as far as `harden_process` does.

**Candidate (the brief's): `shekyl-locked-pages` runs a job on a stack it
owns.**
- The crate owns the stack: locked, kept out of dumps, guarded.
- It wipes that stack when the job ends.
- Decode, key generation, derivation and signing run there.

**Thread per job, or a standing thread.** At the floor, a standing
thread adds 0.068–0.184 ms (4–11 %) to the receipt sign, and a thread per
job adds 1.11–1.36 ms (67–82 %) (§16.3). The pick is a standing thread
per owner.

**What it wipes after each job.** Two ways, measured:
- **A scrub frame** of a size class at or above each job's depth
  (+0.068 ms with the sign's 64 KiB class; the decode's is the 512 KiB
  class, not timed). Each size is a constant measured from today's code: a dependency upgrade or a compiler change
  that deepens a job leaves the part below the scrub unwiped, and
  nothing fails. A gate would have to re-measure each job's depth on
  every pin bump.
- **The whole stack below the thread's own frame,** from the mapping's
  low end, which the crate knows because it made the mapping
  (+0.184 ms). No depth enters it; a deeper job is wiped as fully as a
  shallow one.

The pick is the second: it is the one whose coverage does not depend on
a number measured today. It was timed at the floor only. What it leaves
was not read back, and it was not run on Windows; every "0 after a
scrub" in §16.3 is the scrub frame's. The per-platform test in the cost
below (the stack read back as wiped after a job) is where it is shown.

**The owners.** Most of today's secret jobs already leave their
caller's thread for `tokio`'s blocking pool, whose stacks are the
system's:
- the stake actor's funding match, in `stake_engine/actor.rs:300`;
- the persona scan, in `stake_engine/scan.rs:64`;
- wallet-rpc's password check, in `shekyl-wallet-rpc/src/lifecycle.rs:1014`;
- the clearnet Noise handshake, in `shekyl-clearnet/src/handshake.rs:104`,
  `:176` and `:256`.

For these, a standing locked thread replaces that hop; it does not add
one. The receipt sign is different. The serve loop's pre-flight
(`shekyl-p-serve/src/serve.rs:1090`) and its sign (`:1227`) go to the
blocking pool, but the sign itself does not run there: the blocking
thread parks on the stake actor's reply
(`shekyl-engine-core/src/engine/stake_engine/serving/receipt_key.rs:148`),
and the actor signs in its own task, on a runtime worker's stack. For
that path a locked thread is a hop added after the actor's, unless the
signer leaves the actor for the locked thread, whose hop then takes the
actor's place. The +0.068–0.184 ms above is against the sign on the
caller's thread; today's path with its two hops was not measured. Its
owners:
- **The wallet's KeyActor:** the wallet's derivations, its signing and
  its scan's decapsulations.
- **A serving half's signer:** the receipt signer's decode and each
  receipt sign. The sign takes the signer by `&mut` and is serialised
  already.
- **A custody half:** its key rebuild and its signing.
- **`shekyld`'s handshake thread:** the P2P runtime's one blocking thread
  (`shekyl-transport-layer/src/spans.rs:83`), where the clearnet
  handshakes already run.
- **The tunnel's and the channel's handshake.**

`shekyl-runtime`'s `ThreadHooks` (`shekyl-runtime/src/lib.rs:120`) can
lock a pool thread's own stack from inside it, the route for a thread
the crate does not start.

**What it adds to each binary's locked pages** (§4's tables). Each
stack's size is the deepest job it runs, measured at the floor, plus
64 KiB of margin. Pages are 4 KiB here; at 16 KiB, a quarter. The jobs
probed are those in §16.3. Not probed: a transaction's signing and its
membership proof, the claim key's SLH-DSA key generation, FROST signing,
and the handshakes themselves (the closures at
`shekyl-clearnet/src/handshake.rs:104`, `:176` and `:256`, and the
tunnel's and the channel's), of which only the ML-KEM steps were run.
So every row but the serving half's signer is a lower bound; those
stacks are sized when the jobs are measured, in the crate's PR.

| owner | deepest job (floor) | stack | pages | §4's arena |
| --- | --- | --- | --- | --- |
| serving half's signer | the decode, 363,136 B | 419 KiB | 105 | 632 (1,000 slots, one live) |
| custody half | `from_seeds`, 301,232 B | 359 KiB | at least 90 | 676 (260 slots) to 2,595 (1,000) |
| desk wallet or wallet-rpc, one serving persona (until slice 7) | the decode, 363,136 B | 419 KiB | at least 105 | 36 |
| desk wallet or wallet-rpc, no persona | a persona derivation, 313,744 B | 371 KiB | at least 93 | 11 |
| `shekyld`, one handshake thread | ML-KEM key generation and encapsulation, 41,632 B | 105 KiB | at least 27 | 2,048 |
| the tunnel | the same | 105 KiB | at least 27 | — |

`shekyld`'s arena is sized to its lock limit (§4): the fixed secrets
first, then the inbound sessions in what remains. A locked stack is
fixed, so its pages are taken before the session region is sized, and
the daemon still starts under the default limit. What the stack costs
is inbound sessions, 32 to a page: at the Linux unit's default 8 MiB,
its at least 27 pages leave at most 2,018 of the 2,045 for sessions, and
the arena's bound falls from 65,440 to at most 64,576. Where the
constant of 65,536 sessions binds instead (§4), the stack's pages are
added to the arena's.

A desk wallet's arena goes from 11–65 pages to at least about 104–170,
which is within an 8 MiB Linux login limit (2,048 pages) unless the jobs
not probed are several times deeper. It is over FreeBSD's
64 KiB login limit (16 pages) and Windows' default working set
(44 pages), as the arena already is (§4).

**What it does not cover:**
- **registers and vector registers,** which hold key material after a
  job until overwritten, and are saved into kernel memory at each
  context switch;
- **a library's own heap:** `HybridSecretKey`'s two `Vec<u8>`
  (`signature.rs:137`) are in ordinary memory, and are inventory rows of
  their own (§10);
- **what crosses the hop:** the job's closure and its inputs and outputs
  pass through ordinary memory (a `Box` and a channel). A secret that
  must not do so is drawn from the arena before the hop;
- **thread-local storage outside the stack** on FreeBSD, macOS and
  Windows. On Linux glibc puts it in the given stack;
- **signal frames** land on the thread's own stack, so they are covered;
- **a hibernation image or a guest's snapshot** (§1).

**The fallback, compared.**
- **(f1) A scrub frame after each job, on the thread that ran it
  (measured: +0.020 ms on the sign).** It removed every copy of the five
  keys searched, on every platform. But the stack stays an ordinary one: not locked, so a desk
  wallet's job can reach swap, and out of a dump only by
  `harden_process`. And the scrub's size must cover the job's depth,
  which a dependency upgrade can move; a gate would have to measure it
  on each pin bump.
- **(f2) A decode into caller-provided memory for `fn-dsa-sign`,**
  upstream or first-party. It removes the decode's copy only, not
  ML-DSA's `K` or a derivation's copies. It needs a change to a
  pre-standard crate (`FN_DSA_HYBRID.md` §2; rule 17).

**Pick: the crate-owned stack,** a standing thread per owner that wipes
its stack below its own frame after each job, with each platform's route:
- on Linux, FreeBSD and macOS, a stack the crate maps, with a guard page
  below it;
- on Windows, a thread the crate starts with its stack committed at
  creation, its lowest page made a guard page, the rest locked in place.

It reverses `LS-Q6`'s "what stays outside" for every job that runs
there. Cost:
- `pthread_attr_setstack` declared by the crate for FreeBSD and macOS;
- a per-platform test that reads the stack back as locked and as wiped
  after a job;
- the hop and the wipe on each secret job (+0.184 ms on the receipt
  sign at the floor);
- the pages in the table above.

If (f1) alone is preferred, it is the lighter change, and the swap half
for a desk wallet's one-computation secrets stays open as `LS-Q6` left
it.

**RULED (Rick, 2027-01-01), with four conditions.** The crate owns a
stack for work on secrets: mapped by the crate, locked, excluded from
dumps, guarded. One standing thread per owner. After each job the whole
stack below the thread's resting frame is wiped. The fixed-size wipe and
the thread-per-job forms are refused.
1. The whole-stack wipe is read back clean on Linux, FreeBSD, macOS and
   Windows before the PR that adds it merges. Timing it is not proof.
2. Parallel work gets an answer. Wallet scan throughput is measured at
   the Pi 4 under this design, and the PR states whether one stack is
   enough.
3. A secret leaves a job only through an arena slot. A job fills slots it
   was handed and returns handles or public values.
4. The jobs not yet probed are measured: transaction signing and
   proving, SLH-DSA key generation, FROST signing, the full handshakes.
   Page counts are minimums until then.

The design states what this does not cover: CPU registers, memory a
library allocates for itself, hibernation images and VM snapshots (the
list above).

*Lane's note, not part of the ruling:* "mapped by the crate" is the
Unix route. On Windows the probed route (§16.3) is a thread the crate
starts with its stack committed at creation, its lowest page made a
guard page and the rest locked; the crate does not map that stack
itself. Whether the ruling admits that route is put to Rick; it does
not change step 2a.

### 16.9 `LS-Q15`: the order

Each PR has its own validation surface (rule 119). No PR leaves a shipped
binary claiming more than it does: a binary's status read says
"protected" only for the types already moved, and rule 135's text is
already ruled (§12).

1. **#2187.** The unit probe's calls, and the receipt signer's path in
   §9. Reviewed; it lands now, independent of this round. Surface: a CI
   script and docs.
2. **The crate:**
   - reservations, `Need` and the unprotected capability (`LS-Q11`,
     `LS-Q12`);
   - the owned stack and its standing thread on each platform (`LS-Q14`),
     with the depths of the jobs §16.8 did not probe measured;
   - the `HeapSecret` name exported (`LS-Q13`).

   No caller yet. Surface: the crate's tests on each platform, Miri, and
   Crypto Audit's review.
3. **`shekyl_process::start` takes the plan step (`LS-Q10`).**
   - Every binary's first statement changes, with a plan of only the
     units it already holds in the arena, which is none.
   - The test fixture, the tools and the fuzz initialisation.
   - `check_binaries_start_first.py`.

   Surface: every binary's start and every test process. Nothing moves
   into the arena yet, so nothing claims to.
4. **`HeapSecret` onto the arena,** and `shekyl-heap-secret` deleted.
   - The 24 sites, the units' `Need`s and their tests, and the
     admissions that reserve them.
   - The one-computation jobs onto the owned stack, with the KeyActor
     and the signers as owners.

   Surface: `shekyl-crypto-pq`, `shekyl-onion-key` and their callers'
   admission paths. Each binary's status read covers these types from
   this PR.
5. **The other `long` rows, one surface each,** in this order:
   1. the tunnel: the channel's keys and sessions;
   2. `shekyld`: the onion key, the SOCKS credential and the sessions,
      with the inbound bound's second input (§4);
   3. wallet-rpc: the wallet's keys, the KeyActor's stack and its
      password;
   4. the desk wallet: `shekyl-cli` and, paired, the GUI wallet's half.

   Each PR's status read grows by what it moves. The FOLLOWUPS row for
   the long-lived secret types stays open until the last one lands.

The staking halves take their plans and stacks in their own slices
(`STAKING_SERVICE.md` §8). They are not in the matrix yet.

**RULED (Rick, 2027-01-01), with step 2 split.**
- **1.** #2187 (merged).
- **2a.** The crate: reservations, per-unit `Need`, the `Unprotected`
  capability, the `HeapSecret` name. No callers.
- **2b.** The crate: the owned stack on each platform. Carries `LS-Q14`'s
  conditions 1, 2 and 4.
- **3.** `shekyl_process::start` takes the plan step in every binary, the
  test fixture, the tools and the fuzz harnesses. Plans are empty.
- **4.** `HeapSecret` moves onto the arena: the 24 sites, unit
  declarations and tests, reservations at admission, one-computation jobs
  onto the owned stack. `shekyl-heap-secret` is deleted. Depends on 2b.
- **5.** The other 51 rows, one binary per PR: the tunnel, `shekyld`,
  wallet-rpc, then the desk wallet with the GUI's half.

Across the steps:

- The staking halves take theirs in their own slices.
- No step lets a binary's status claim more than that step moved.
- The FOLLOWUPS row stays open until the last binary lands.
- Release notes for any cut made mid-sequence name the binaries that have
  moved.
- 2a and 2b are built by Crypto Audit and reviewed by the staking service
  lane.

**Who builds (Rick, 2027-01-01).** Crypto Audit builds the steps from 2a
on. The staking service lane reviews its locked-storage PRs, and Crypto
Audit reviews the staking service lane's. The staking service's slices 5
and 6 (`STAKING_SERVICE.md` §8) use the crate and do not change it; what
a slice needs that the crate lacks is asked of Crypto Audit, not added in
the slice. Between the two lanes: 2a lands before slice 5 starts its
arena plan, and 2b lands before slice 6 moves the halves' keys.

**The order from 2a (Rick, 2027-01-02).** 2a is merged (#2195). Then:

1. **The persona PR.** It has no prerequisite, and slice 5's PR D waits
   only on it.
2. **Step 3**, as above. The GUI wallet's half is a paired PR. The
   staking service's two binaries take the new form in whichever of step
   3 and #2203 lands second.
3. **2b**, its rulings unchanged. The owned stack has its own modules and
   its own test files.
4. **The rest of step 4**, then **step 5**.

The persona PR moves the staking service's path, from a stored block to
keys, onto reservations, and that path has no other constructor:

- the serving and custody keys, spend, view and ML-KEM included;
- the seed sets opened from a block, and the release seed;
- the wrapping key and the body-store key.

That path has no production caller yet. The wallet's in-process path
(`derive_archival_p_keys`, `ArchivalPKeys`, the stake engine's bundles)
keeps today's storage until slice 7 moves staking out of the wallet.
Key generation stays one path: the service's form and the wallet's
come from the same derivation functions, which write into whatever
storage the caller passes.

The four shared types (`HybridSecretKey`, `FnDsaHybridSecretKey`,
`OnionKeypair`, `TxSeedHedgeKey`) each gain an arena-held form, defined
beside the type, and a borrowed form that both it and today's owned type
can lend. Signing and derivation take the borrowed form. Step 4 moves
the other holders onto the arena-held form and deletes the heap form.
Where a library returns a key by value, the persona PR names the copy;
2b covers it. The copies, by type:

- `HybridSecretKey`: ML-DSA-65's `into_bytes` at keygen and
  `try_from_bytes` at sign; Ed25519's `SigningKey::from_bytes` at sign.
- `FnDsaHybridSecretKey`: the FN-DSA key's decode at sign, and
  Ed25519's `SigningKey::from_bytes`.
- `MlKem768DecapKey`: fips203's `dk.into_bytes()` at keygen.
- `SpendSecret`, `ViewSecret`: the reduced `Scalar`s.
- `TxSeedHedgeKey`: the `hedged_seed` output. The release seed leaves a
  slot through `release_tx_key` into `TxKey`.
- `PersonaWrappingKey`: `aead_key` and the cipher's key schedule.
- In transit: `PersonaHandoff`'s `Zeroizing<Vec<u8>>`, the
  systemd-creds plaintext, and the keystore's key-file read.

### 16.10 Attacker objectives (rule 126 A3)

- **Read a key from swap** after a crash or a power cut:
  - the arena covers the long-lived secrets;
  - `LS-Q14` covers one computation's copies;
  - what crosses the hop: a secret leaves a job only through an arena
    slot (`LS-Q14`'s condition 3); a secret going into a job is drawn
    from the arena before the hop (§16.8).
- **Read a key from a core dump or a crash report:**
  - `harden_process` at process scope;
  - dump exclusion on the arena and the owned stacks;
  - the Windows policy check (§7).
- **Read a dead stack frame through a later memory-disclosure bug** in
  the same process, such as a read of uninitialised memory in a parser:
  - the owned stack's wipe after each job;
  - (f1)'s scrub as the fallback.

  Registers stay open.
- **Drive a service into ordinary memory by filling its arena:**
  `LS-Q11`. There is no call that does it in a service, and the refusal
  is at admission.
- **Read the parent's pages from a forked child:** the wipe on fork on
  each mapping, the owned stacks included, and the fork-site gate (§15).
- **Make a desk wallet run unprotected without the person knowing:** the
  record and the status read (`LS-Q3`, `LS-Q11`), for as long as it is
  true.
